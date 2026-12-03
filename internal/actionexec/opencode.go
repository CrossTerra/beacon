package actionexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/CrossTerra/beacon/internal/supervisor"
)

const OpenCodeVersion = "2.2.6"

var (
	ErrOpenCodeMissing     = errors.New("OpenCode executable missing")
	ErrOpenCodeVersion     = errors.New("OpenCode version could not be determined")
	ErrOpenCodeUnsafe      = fmt.Errorf("OpenCode: %w", supervisor.ErrUnsafeExecutable)
	ErrOpenCodeLink        = fmt.Errorf("the resolved OpenCode path contains a symbolic link (%w)", ErrOpenCodeUnsafe)
	openCodeVersionPattern = regexp.MustCompile(`^(?:opencode v)?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

func ValidOpenCodePath(path string) bool {
	return absolutePath(path) && !strings.ContainsRune(path, ':') && strings.IndexFunc(path, unicode.IsControl) == -1
}

// DiscoverOpenCode searches absolute PATH entries, then the standard install locations.
// An unsafe candidate is never used; keep the first reason if no vetted copy is found.
func DiscoverOpenCode(home, pathEnv string) (string, error) {
	dirs := filepath.SplitList(pathEnv)
	if ValidOpenCodePath(home) {
		dirs = append(dirs, filepath.Join(home, ".opencode/bin"))
	}
	return findOpenCode(append(dirs, "/opt/homebrew/bin", "/usr/local/bin"))
}

func findOpenCode(dirs []string) (string, error) {
	var unsafe error
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) {
			continue // including empty PATH entries; never search relative to the working directory
		}
		path := filepath.Join(dir, "opencode")
		resolved, err := VetOpenCode(path)
		if err == nil {
			return resolved, nil
		}
		if unsafe == nil && errors.Is(err, ErrOpenCodeUnsafe) {
			if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
				unsafe = fmt.Errorf("%q: %w", path, err)
			}
		}
	}
	if unsafe != nil {
		return "", unsafe
	}
	return "", ErrOpenCodeMissing
}

func VetOpenCode(path string) (string, error) {
	if !ValidOpenCodePath(path) {
		return "", ErrOpenCodeUnsafe
	}
	resolved, err := supervisor.ResolveTrustedExecutable(path)
	if err == nil && !ValidOpenCodePath(resolved) {
		return "", ErrOpenCodeUnsafe
	}
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return resolved, openCodePathError(err)
	}
	return "", fmt.Errorf("%w: %v", ErrOpenCodeUnsafe, err)
}

func CheckOpenCode(path string) error {
	if !ValidOpenCodePath(path) {
		return ErrOpenCodeUnsafe
	}
	return openCodePathError(supervisor.CheckTrustedExecutable(path))
}

func openCodePathError(err error) error {
	if errors.Is(err, supervisor.ErrExecutableLink) {
		return ErrOpenCodeLink
	}
	if errors.Is(err, os.ErrNotExist) {
		return ErrOpenCodeMissing
	}
	if err != nil {
		return ErrOpenCodeUnsafe
	}
	return nil
}

type OpenCodeProbe struct {
	Version string
	Order   int // relative to the minimum supported version
}

// ProbeOpenCode asks only for the version, in disposable directories and without the login environment.
// The caller supplies a resolved path. This check is not a sandbox.
func ProbeOpenCode(ctx context.Context, path string) (OpenCodeProbe, error) {
	scratch, err := os.MkdirTemp("", "beacon-opencode-version-")
	if err != nil {
		return OpenCodeProbe{}, ErrOpenCodeVersion
	}
	defer os.RemoveAll(scratch)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.Dir = scratch
	cmd.Env = []string{"HOME=" + scratch, "TMPDIR=" + scratch, "LANG=C", "PATH=/usr/bin:/bin",
		"OPENCODE_DISABLE_AUTOUPDATE=1", "OPENCODE_DISABLE_MODELS_FETCH=1", "DISABLE_TELEMETRY=1"}
	cmd.WaitDelay = 100 * time.Millisecond
	var out versionOutput
	cmd.Stdout = &out
	if err := CheckOpenCode(path); err != nil {
		return OpenCodeProbe{}, err
	}
	if cmd.Run() != nil {
		if ctx.Err() != nil {
			return OpenCodeProbe{}, fmt.Errorf("OpenCode --version: %w", ctx.Err())
		}
		return OpenCodeProbe{}, ErrOpenCodeVersion
	}
	match := openCodeVersionPattern.FindStringSubmatch(strings.TrimSpace(out.buf.String()))
	if match == nil {
		return OpenCodeProbe{}, ErrOpenCodeVersion
	}
	minimum := strings.Split(OpenCodeVersion, ".")
	order := 0
	for i, want := range minimum {
		got := match[i+1]
		order = len(got) - len(want)
		if order == 0 {
			order = strings.Compare(got, want)
		}
		if order != 0 {
			break
		}
	}
	if order == 0 && match[4] != "" {
		order = -1 // A prerelease of the minimum is older than the release itself.
	}
	return OpenCodeProbe{strings.Join(match[1:4], ".") + match[4] + match[5], order}, nil
}

type versionOutput struct{ buf bytes.Buffer }

func (b *versionOutput) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > 512 {
		return 0, ErrOpenCodeVersion
	}
	return b.buf.Write(p)
}
