package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"unicode"
	"unicode/utf8"
)

const connectUsage = "usage: beacon connect opencode|claude|codex [--replace], beacon connect --remove <app>, or beacon connect claude-desktop (macOS only)"
const connectClaudeDesktopTarget = "claude-desktop"
const connectClaudeDesktopProject = `When I say "Start Signal", and at the start of each conversation, call the signal start_session tool.`

// Adapters own their config formats and the mechanism that writes them. A direct
// replacement can remove and add in a single commit; CLI adapters can reuse remove.
type connectAdapter interface {
	locate(context.Context) error
	read() (connectState, error)
	add(context.Context, connectState, string) error
	next() (name, check string)
}

type connectRemovable interface {
	connectAdapter
	remove(context.Context, connectState) error
}

type connectState struct {
	file     connectFile
	document connectObject
	entry    connectObject
	match    bool
	others   any // parsed MCP values; never use in a diagnostic
	projects int
	span     connectJSONSpan
	legacy   bool
	insertAt int
	// OpenCode can create either filename if neither existed before a native add.
	firstWriteAlternative string
}

type connectObject = map[string]any

func (a *app) cmdConnect(ctx context.Context, args []string) error {
	home, _ := os.UserHomeDir()
	exe, _ := os.Executable()
	return connect(ctx, args, runtime.GOOS, home, exe, a.stdout, a.stderr, probeConnectBeacon)
}

type connectProbe func(ctx context.Context, home, binary string) error

func connect(ctx context.Context, args []string, goos, home, exe string, out, warnings io.Writer, probe connectProbe) (err error) {
	if len(args) == 0 || len(args) > 2 {
		return errors.New(connectUsage)
	}
	name := args[0]
	removing := name == "--remove" && len(args) == 2
	replacing := len(args) == 2 && args[1] == "--replace" && !removing
	if removing {
		name = args[1]
	} else if len(args) == 2 && !replacing {
		return errors.New(connectUsage)
	}
	desktop := name == connectClaudeDesktopTarget
	if name != "opencode" && name != "claude" && name != "codex" && !desktop {
		return errors.New(connectUsage)
	}
	if desktop {
		if goos != "darwin" {
			return errors.New("beacon connect claude-desktop is supported only on macOS")
		}
		if replacing || removing {
			return errors.New("beacon connect claude-desktop does not support --replace or --remove; review or remove the entry in Claude Desktop’s configuration")
		}
	}
	binary, err := installedConnectBinary(home, exe)
	if err != nil {
		return err
	}
	defer func() {
		var link connectSymlinkError
		if errors.As(err, &link) {
			err = fmt.Errorf("%w; %s", err, connectManualEntry(name, binary, removing))
		}
	}()
	var adapter connectAdapter
	switch name {
	case "opencode":
		adapter = &connectOpenCode{home: home, binary: binary}
	case "claude":
		adapter = &connectClaude{home: home, binary: binary}
	case connectClaudeDesktopTarget:
		adapter = &connectClaudeDesktop{home: home, binary: binary}
	case "codex":
		adapter = &connectCodex{home: home, binary: binary}
	}
	if err := adapter.locate(ctx); err != nil {
		return err
	}
	state, err := adapter.read()
	if err != nil {
		return err
	}
	label, check := adapter.next()
	next := fmt.Sprintf(`Open a new project session, check %s, then say "Start Signal".`, check)
	if desktop {
		next = `Quit and reopen Claude Desktop, paste this line into your Project instructions, then say "Start Signal".` + "\n" + connectClaudeDesktopProject
	}
	if state.projects > 0 && !removing {
		fmt.Fprintf(warnings, "Claude Code has a project-specific signal entry in %d project(s). Review those overrides in Claude Code before using Signal there.\n", state.projects)
	}
	if removing && state.entry == nil {
		forgetMCPRegistration(binary, name)
		fmt.Fprintf(out, "%s: no user-level signal entry to remove.\n", label)
		return nil
	}
	if !removing && state.match {
		rememberMCPRegistration(binary, name, state.file)
		fmt.Fprintf(out, "%s: signal already connected. %s\n", label, next)
		return nil
	}
	if state.entry != nil && (!replacing || removing) && !state.match {
		if desktop {
			return fmt.Errorf("%s has a different user-level signal entry in %q (%s); review it in the app. Beacon did not change it. To connect with Beacon, remove the old entry in Claude Desktop’s configuration and retry", label, state.file.path, summarizeConnectEntry(state.entry))
		}
		return fmt.Errorf("%s has a different user-level signal entry in %q (%s); review it in the app. To replace it with Beacon, run `beacon connect %s --replace`. To delete it without replacing it, use the app's configuration", label, state.file.path, summarizeConnectEntry(state.entry), name)
	}
	if removing {
		remover, ok := adapter.(connectRemovable)
		if !ok {
			return errors.New(connectUsage)
		}
		if err := remover.remove(ctx, state); err != nil {
			return err
		}
		forgetMCPRegistration(binary, name)
		fmt.Fprintf(out, "%s: removed user-level signal. Open a new project session and check %s.\n", label, check)
		return nil
	}
	fmt.Fprintln(warnings, "Checking that Beacon can reach Signal…")
	if err := probe(ctx, home, binary); err != nil {
		return err
	}
	// Warn before attempting replacement: an app-owned remove can succeed even
	// when the ensuing add fails. Never restore a possibly credential-bearing entry.
	if state.entry != nil {
		for _, id := range connectKeyIDs(state.entry) {
			fmt.Fprintf(warnings, "Removing the old signal entry does not revoke its plaintext Signal key, and the app may keep copies of its old config. Revoke %s in Signal unless something still uses that key.\n", id)
		}
	}
	if err := adapter.add(ctx, state, binary); err != nil {
		return err
	}
	if tracksMCPRegistration(name) {
		if current, err := adapter.read(); err == nil && current.match {
			rememberMCPRegistration(binary, name, current.file)
		}
	}
	fmt.Fprintf(out, "%s: connected user-level signal. %s\n", label, next)
	return nil
}

// The installer publishes to this stable path. A PATH resolution alone does
// not prove that this invocation is the installed build.
func installedConnectBinary(home, exe string) (string, error) {
	const install = "run the Beacon installer or update Beacon, then use ~/.local/bin/beacon connect"
	if !filepath.IsAbs(home) || !utf8.ValidString(home) || containsConnectControl(home) {
		return "", errors.New("HOME must be an absolute path without control characters; correct it and retry")
	}
	path := filepath.Join(home, ".local", "bin", "beacon")
	a, err := os.Lstat(path)
	b, exeErr := os.Stat(exe)
	if err != nil || exeErr != nil || !a.Mode().IsRegular() || a.Mode().Perm()&0111 == 0 || !os.SameFile(a, b) {
		return "", errors.New("this is not the installed Beacon; " + install)
	}
	return path, nil
}

func containsConnectControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return true
		}
	}
	return false
}

func connectConfigDir(home, env, fallback string) (string, error) {
	dir := os.Getenv(env)
	if dir == "" {
		return filepath.Join(home, fallback), nil
	}
	if !filepath.IsAbs(dir) || !utf8.ValidString(dir) || containsConnectControl(dir) {
		return "", fmt.Errorf("%s must be an absolute path without control characters; correct it or unset it and retry", env)
	}
	return filepath.Clean(dir), nil
}

func connectTable(parent connectObject, key string) (connectObject, bool) {
	x, exists := parent[key]
	if !exists {
		return nil, true
	}
	m, ok := x.(map[string]any)
	return m, ok
}

func connectWithoutSignal(servers connectObject) connectObject {
	result := make(connectObject)
	for name, entry := range servers {
		if name != "signal" {
			result[name] = entry
		}
	}
	return result
}

func connectStrings(value any) ([]string, bool) {
	if a, ok := value.([]string); ok {
		return a, true
	}
	a, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(a))
	for _, x := range a {
		s, ok := x.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}
