package actionexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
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
	Opencode              string     `json:"opencode"`
	OpenCodeExplicit      bool       `json:"-"`
	Models                []string   `json:"models"`
	Checkouts             []Checkout `json:"checkouts"`
	Path                  []string   `json:"path,omitempty"`
	Continue              bool       `json:"continue,omitempty"` // opt in only once Signal accepts params.continue
	LegacyPlaybookIgnored bool       `json:"-"`                  // doctor notice only; no checkout playbook is read
	// Git is the vetted executable review loops run (DEC-104): an explicit path, or discovery.
	// It is empty when Git is missing or unsafe, and GitProblem says why.
	Git         string `json:"git,omitempty"`
	GitExplicit bool   `json:"-"`
	GitProblem  error  `json:"-"`
	// ActiveLoops is the owner's limit on review loops that are running or need reapproval.
	ActiveLoops int `json:"active_loops,omitempty"`
	// WorkLoop configures the person's work loop (DEC-113). Without it the loop cannot start.
	WorkLoop *WorkLoopSettings `json:"work_loop,omitempty"`
	// LoginShell, when set, gives every agent the environment this shell ends with as an interactive login
	// shell, as if the person started the agent from a terminal (DEC-125). Without it agents get the fixed
	// run environment.
	LoginShell string `json:"login_shell,omitempty"`
}

// WorkLoopSettings name the checkout the work loop runs in, its model and, optionally, the OpenCode
// agent it uses and how often Beacon wakes it when idle.
type WorkLoopSettings struct {
	Checkout    string `json:"checkout"`
	Model       string `json:"model"`
	Agent       string `json:"agent,omitempty"`
	WakeMinutes *int   `json:"wake_minutes,omitempty"`
}

// DefaultWakeMinutes is how often Beacon wakes an idle work loop unless the owner sets it.
const DefaultWakeMinutes = 30

// Wake returns the idle wake interval; zero turns interval wake-ups off.
func (w WorkLoopSettings) Wake() time.Duration {
	if w.WakeMinutes == nil {
		return DefaultWakeMinutes * time.Minute
	}
	return time.Duration(*w.WakeMinutes) * time.Minute
}

// Params are the work loop proposal's parameters for these settings.
func (w WorkLoopSettings) Params() approval.Object {
	o := approval.Object{"checkout": w.Checkout, "model": w.Model}
	if w.Agent != "" {
		o["agent"] = w.Agent
	}
	return o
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
// parsed settings alongside an OpenCode path error so diagnostics can still use
// the owner's settings. That path must not be used to launch a run.
func LoadRunSettings(dir string) (*RunSettings, error) {
	s, err := ReadRunSettings(dir)
	if err != nil || s == nil {
		return s, err
	}
	home, _ := os.UserHomeDir()
	// Missing or unsafe Git disables only review loops, never agent runs.
	s.Git, s.GitProblem = ResolveRunGit(s, os.Getenv("PATH"))
	s.Opencode, err = ResolveRunOpenCode(s, home, os.Getenv("PATH"))
	return s, err
}

// ResolveRunGit honors an explicit git path; otherwise it uses local discovery.
func ResolveRunGit(s *RunSettings, pathEnv string) (string, error) {
	if s != nil && s.GitExplicit {
		return VetGit(s.Git)
	}
	return DiscoverGit(pathEnv)
}

// ActiveLoopLimit resolves the owner's active_loops setting.
func (s RunSettings) ActiveLoopLimit() int {
	if s.ActiveLoops == 0 {
		return approval.DefaultActiveLoops
	}
	return s.ActiveLoops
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
	var wire struct {
		RunSettings
		Playbook json.RawMessage `json:"playbook"` // ignored, regardless of its shape
	}
	if err := d.Decode(&wire); err != nil {
		var e *json.UnmarshalTypeError
		if errors.As(err, &e) && e.Field != "" {
			// The decoder supplies the Go struct's JSON field names, not the input keys.
			return nil, runSettingsError(e.Field, "wrong JSON type")
		}
		return nil, runSettingsError("JSON", "contains an unknown setting; use only documented fields")
	}
	s := wire.RunSettings
	s.LegacyPlaybookIgnored = wire.Playbook != nil
	if len(s.Models) == 0 || len(s.Models) > 128 {
		return nil, runSettingsError("models", "list 1 to 128 model IDs")
	}
	if len(s.Checkouts) == 0 || len(s.Checkouts) > 64 {
		return nil, runSettingsError("checkouts", "list 1 to 64 checkouts")
	}
	loopsSet := false
	// JSON's struct decoder also accepts case-insensitive field names. Do not treat
	// such an explicit choice (including an invalid empty one) as an omitted setting.
	for key := range obj {
		s.OpenCodeExplicit = s.OpenCodeExplicit || strings.EqualFold(key, "opencode")
		s.GitExplicit = s.GitExplicit || strings.EqualFold(key, "git")
		loopsSet = loopsSet || strings.EqualFold(key, "active_loops")
	}
	if s.OpenCodeExplicit && !ValidOpenCodePath(s.Opencode) {
		return nil, runSettingsError("opencode", "use a clean absolute executable path without colons or control characters")
	}
	if s.GitExplicit && !ValidOpenCodePath(s.Git) {
		return nil, runSettingsError("git", "use a clean absolute executable path without colons or control characters")
	}
	if loopsSet && (s.ActiveLoops < 1 || s.ActiveLoops > approval.MaxActiveLoops) {
		return nil, runSettingsError("active_loops", fmt.Sprintf("use an integer from 1 to %d", approval.MaxActiveLoops))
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
	if w := s.WorkLoop; w != nil {
		switch {
		case !names[w.Checkout]:
			return nil, runSettingsError("work_loop.checkout", "name one of the configured checkouts")
		case !models[w.Model]:
			return nil, runSettingsError("work_loop.model", "name one of the configured models")
		case approval.WorkLoop.CheckParams(w.Params()) != nil:
			return nil, runSettingsError("work_loop.agent", "use a lowercase OpenCode agent name, or omit it")
		case w.WakeMinutes != nil && (*w.WakeMinutes < 0 || *w.WakeMinutes > 1440):
			return nil, runSettingsError("work_loop.wake_minutes", "use an integer from 0 (off) to 1440")
		}
	}
	if s.LoginShell != "" {
		// Resolve trusted links, as for OpenCode and Git: on many Linux systems /bin is a link to /usr/bin.
		resolved, err := supervisor.ResolveTrustedExecutable(s.LoginShell)
		if !ValidOpenCodePath(s.LoginShell) || err != nil || !ValidOpenCodePath(resolved) {
			return nil, runSettingsError("login_shell", "use the absolute path of a trusted shell executable, such as /bin/bash")
		}
		s.LoginShell = resolved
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
