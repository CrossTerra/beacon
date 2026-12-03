package actionexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/supervisor"
	"golang.org/x/sys/unix"
)

const runSettingsName = "agent-runs.json"

type Checkout struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	Worktrees string `json:"worktrees,omitempty"`
}

type RunSettings struct {
	Opencode         string     `json:"opencode"`
	OpenCodeExplicit bool       `json:"-"`
	Models           []string   `json:"models"`
	Checkouts        []Checkout `json:"checkouts"`
	Path             []string   `json:"path,omitempty"`
	Continue         bool       `json:"continue,omitempty"` // opt in only once Signal accepts params.continue
	Playbook         *Playbook  `json:"playbook,omitempty"`
}

// Playbook names a directory in the committed tree of a registered checkout.
type Playbook struct {
	Checkout string `json:"checkout"`
	Path     string `json:"path"`
}

func (s *RunSettings) PlaybookCheckout() (Checkout, bool) {
	if s == nil || s.Playbook == nil || len(s.Playbook.Path) > 1024 || !fs.ValidPath(s.Playbook.Path) ||
		s.Playbook.Path == "." || strings.ContainsAny(s.Playbook.Path, "\\\x00\r\n") {
		return Checkout{}, false
	}
	for _, c := range s.Checkouts {
		if c.Name == s.Playbook.Checkout {
			return c, true
		}
	}
	return Checkout{}, false
}

var errRunSettings = errors.New("invalid agent-runs.json")

// ErrRunSettingsUnreadable means an I/O failure prevented validation, rather than
// a confirmed problem with the file or its contents.
var ErrRunSettingsUnreadable = errors.New("could not read agent-runs.json")

// Report only schema field names, indexes, and fixed reasons, never file contents.
func runSettingsError(field, reason string) error {
	return fmt.Errorf("%w: %s: %s", errRunSettings, field, reason)
}

// LoadRunSettings validates the file and resolves the OpenCode executable. It returns
// parsed settings alongside an OpenCode path error so diagnostics and playbook
// readers can still use the owner's settings. That path must not be used to launch a run.
func LoadRunSettings(dir string) (*RunSettings, error) {
	s, err := ReadRunSettings(dir)
	if err != nil || s == nil {
		return s, err
	}
	home, _ := os.UserHomeDir()
	s.Opencode, err = ResolveRunOpenCode(s, home, os.Getenv("PATH"))
	return s, err
}

// ResolveRunOpenCode honors an explicit path; otherwise it uses local discovery.
func ResolveRunOpenCode(s *RunSettings, home, pathEnv string) (string, error) {
	if s != nil && s.OpenCodeExplicit {
		return VetOpenCode(s.Opencode)
	}
	return DiscoverOpenCode(home, pathEnv)
}

// ReadRunSettings reads settings without touching the selected executable.
func ReadRunSettings(dir string) (*RunSettings, error) {
	f, err := approval.OpenPrivate(filepath.Join(dir, runSettingsName), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		if errors.Is(err, approval.ErrPrivate) || errors.Is(err, unix.ELOOP) || errors.Is(err, os.ErrPermission) {
			return nil, runSettingsError("file permissions", "use a readable, single-link regular file owned by your user with mode 0600, not a symlink")
		}
		return nil, fmt.Errorf("%w: could not open the file", ErrRunSettingsUnreadable)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	if err != nil {
		return nil, ErrRunSettingsUnreadable
	}
	if len(b) > 64<<10 {
		return nil, runSettingsError("file", "must not exceed 64 KiB")
	}
	obj, err := approval.ParseObject(b)
	if err != nil {
		if !json.Valid(b) {
			return nil, runSettingsError("JSON", "expected one well-formed JSON object")
		}
		return nil, runSettingsError("JSON", "expected an object without duplicate keys or unsupported values")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var s RunSettings
	if err := d.Decode(&s); err != nil {
		var e *json.UnmarshalTypeError
		if errors.As(err, &e) && e.Field != "" {
			// The decoder supplies the Go struct's JSON field names, not the input keys.
			return nil, runSettingsError(e.Field, "wrong JSON type")
		}
		return nil, runSettingsError("JSON", "contains an unknown setting; use only documented fields")
	}
	if len(s.Models) == 0 || len(s.Models) > 128 {
		return nil, runSettingsError("models", "list 1 to 128 model IDs")
	}
	if len(s.Checkouts) == 0 || len(s.Checkouts) > 64 {
		return nil, runSettingsError("checkouts", "list 1 to 64 checkouts")
	}
	// JSON's struct decoder also accepts case-insensitive field names. Do not treat
	// such an explicit choice (including an invalid empty one) as an omitted setting.
	for key := range obj {
		s.OpenCodeExplicit = s.OpenCodeExplicit || strings.EqualFold(key, "opencode")
	}
	if s.OpenCodeExplicit && !ValidOpenCodePath(s.Opencode) {
		return nil, runSettingsError("opencode", "use a clean absolute executable path without colons or control characters")
	}
	models, names := make(map[string]bool), make(map[string]bool)
	for i, model := range s.Models {
		if models[model] {
			return nil, runSettingsError(fmt.Sprintf("models[%d]", i), "duplicate model ID")
		}
		if strings.HasPrefix(model, "-") || approval.Run.CheckParams(approval.Object{
			"checkout": "test", "prompt": "p", "model": model,
		}) != nil {
			return nil, runSettingsError(fmt.Sprintf("models[%d]", i), "use a valid provider/model or provider/model#variant ID that does not start with a hyphen")
		}
		models[model] = true
	}
	for i, c := range s.Checkouts {
		if !absolutePath(c.Path) {
			return nil, runSettingsError(fmt.Sprintf("checkouts[%d].path", i), "use a clean absolute checkout path")
		}
		if c.Worktrees != "" && !absolutePath(c.Worktrees) {
			return nil, runSettingsError(fmt.Sprintf("checkouts[%d].worktrees", i), "use a clean absolute worktree root or omit it")
		}
		if names[c.Name] {
			return nil, runSettingsError(fmt.Sprintf("checkouts[%d].name", i), "duplicate checkout name")
		}
		if approval.Run.CheckParams(approval.Object{
			"checkout": c.Name, "prompt": "p", "model": s.Models[0],
		}) != nil {
			return nil, runSettingsError(fmt.Sprintf("checkouts[%d].name", i), "use a valid checkout name")
		}
		names[c.Name] = true
		// Keep a missing checkout in settings, but never resolve an approval for it until present.
		if path, err := filepath.EvalSymlinks(c.Path); err == nil && absolutePath(path) {
			s.Checkouts[i].Path = path
		}
	}
	for i, dir := range s.Path {
		if !absolutePath(dir) || strings.ContainsRune(dir, ':') {
			return nil, runSettingsError(fmt.Sprintf("path[%d]", i), "use a clean absolute directory path without colons")
		}
		if !supervisor.SafeRunPathDirectory(dir) {
			return nil, runSettingsError(fmt.Sprintf("path[%d]", i), "use an existing directory, not a symlink, with trusted ownership and write permissions")
		}
	}
	return &s, nil
}

func absolutePath(s string) bool {
	return filepath.IsAbs(s) && filepath.Clean(s) == s && len(s) <= 4096 && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func executableFile(path string) bool {
	s, err := os.Stat(path)
	return err == nil && s.Mode().IsRegular() && unix.Access(path, unix.X_OK) == nil
}
