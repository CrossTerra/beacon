package actionexec

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/CrossTerra/beacon/internal/approval"
)

const OpenCodeVersion = "2.2.6"

var (
	ErrOpenCodeMissing     = errors.New("OpenCode executable missing")
	ErrOpenCodeVersion     = errors.New("OpenCode version could not be determined")
	openCodeVersionPattern = regexp.MustCompile(`^(?:opencode v)?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

func InstalledOpenCode(home string) string { return filepath.Join(home, ".local/bin/opencode") }

func openCodeReceipt(home string) string {
	return filepath.Join(home, ".local/bin/.beacon-opencode-path")
}

func ValidOpenCodePath(path string) bool {
	return absolutePath(path) && !strings.ContainsRune(path, ':') && strings.IndexFunc(path, unicode.IsControl) == -1
}

// DefaultOpenCode never searches the service or doctor's PATH. The installer records the
// absolute path it selected, so the login service uses the same binary without a shell.
func DefaultOpenCode(home string) (string, error) {
	if !ValidOpenCodePath(home) {
		return "", errors.New("invalid OpenCode home directory")
	}
	f, err := approval.OpenPrivate(openCodeReceipt(home), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return InstalledOpenCode(home), nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4098))
	path := strings.TrimSuffix(string(b), "\n")
	if err != nil || !ValidOpenCodePath(path) {
		return "", errors.New("invalid OpenCode path receipt")
	}
	return path, nil
}

func RecordOpenCode(home, path string) error {
	if !ValidOpenCodePath(home) || !ValidOpenCodePath(path) {
		return errors.New("invalid OpenCode path")
	}
	if old, err := DefaultOpenCode(home); err == nil && old == path {
		return nil
	}
	return approval.WritePrivate(openCodeReceipt(home), []byte(path+"\n"))
}

type OpenCodeProbe struct {
	Version string
	Order   int // relative to the minimum supported version
}

// ProbeOpenCode asks only for the version, in disposable directories and without the login environment.
// This is a version check, not authentication or a sandbox for an untrusted executable.
func ProbeOpenCode(ctx context.Context, path string) (OpenCodeProbe, error) {
	if !ValidOpenCodePath(path) || !executableFile(path) {
		return OpenCodeProbe{}, ErrOpenCodeMissing
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return OpenCodeProbe{}, ErrOpenCodeVersion
	}
	scratch, err := os.MkdirTemp("", "beacon-opencode-version-")
	if err != nil {
		return OpenCodeProbe{}, ErrOpenCodeVersion
	}
	defer os.RemoveAll(scratch)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.Dir = scratch
	cmd.Env = []string{"HOME=" + scratch, "TMPDIR=" + scratch, "LANG=C", "PATH=/usr/bin:/bin"}
	cmd.WaitDelay = 100 * time.Millisecond
	var out versionOutput
	cmd.Stdout = &out
	if cmd.Run() != nil {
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
