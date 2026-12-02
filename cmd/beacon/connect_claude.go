package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
)

type connectClaude struct{ home, binary, cli, path string }

func (a *connectClaude) locate(_ context.Context) error {
	a.cli = findConnectCLI(a.home, "claude")
	if a.cli == "" {
		return errors.New("the Claude Code CLI was not found; install Claude Code, put `claude` on PATH, then retry")
	}
	dir, err := connectConfigDir(a.home, "CLAUDE_CONFIG_DIR", ".")
	if err != nil {
		return err
	}
	a.path = filepath.Join(dir, ".claude.json")
	return nil
}

func (a *connectClaude) read() (connectState, error) {
	f, err := readConnectFile(a.path)
	s := connectState{file: f}
	if err != nil {
		return s, err
	}
	doc, _, err := parseConnectJSON(f, false)
	if err != nil {
		return s, err
	}
	bad := f.problem("unsupported Claude Code MCP layout; review the config in Claude Code and retry")
	servers, okUser := connectTable(doc, "mcpServers")
	entry, okEntry := connectTable(servers, "signal")
	projects, okProjects := connectTable(doc, "projects")
	if !okUser || !okEntry || !okProjects {
		return s, bad
	}
	projectServers := make(map[string]connectObject)
	for name, raw := range projects {
		project, ok := raw.(map[string]any)
		if !ok {
			return s, bad
		}
		mcp, ok := connectTable(project, "mcpServers")
		if !ok {
			return s, bad
		}
		if len(mcp) > 0 {
			projectServers[name] = mcp
		}
		if _, exists := mcp["signal"]; exists {
			s.projects++
		}
	}
	// Native commands can add or change Claude's own state fields; only
	// compare the user-scope MCP entries and every stored project MCP map.
	s.others = struct {
		user    connectObject
		project map[string]connectObject
	}{connectWithoutSignal(servers), projectServers}
	s.entry = entry
	env, okEnv := connectTable(entry, "env")
	fields := len(entry)
	if _, hasEnv := entry["env"]; hasEnv {
		fields--
	}
	s.match = okEnv && len(env) == 0 && fields == 3 && entry["type"] == "stdio" && connectLocalArgs(entry, a.binary)
	return s, nil
}

func (a *connectClaude) add(ctx context.Context, before connectState, binary string) error {
	args := []string{"mcp", "add", "--scope", "user", "signal", "--", binary, "mcp"}
	return connectNativeAdd(ctx, a, before, a.home, a.cli, "claude", args)
}

func (a *connectClaude) remove(ctx context.Context, before connectState) error {
	return connectAppEdit(ctx, a, before, a.home, a.cli, true, []string{"mcp", "remove", "--scope", "user", "signal"})
}

func (*connectClaude) next() (string, string) { return "Claude Code", "`/mcp` in Claude Code" }

func connectNativeAdd(ctx context.Context, a connectRemovable, before connectState, home, cli, app string, args []string) (err error) {
	if before.entry != nil {
		if err := a.remove(ctx, before); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				err = fmt.Errorf("the old signal entry was removed; after resolving the error, run `beacon connect %s` again to finish: %w", app, err)
			}
		}()
		now, err := a.read()
		if err != nil {
			return err
		}
		if now.entry != nil || now.file.path != before.file.path || !reflect.DeepEqual(before.others, now.others) {
			return before.file.problem("MCP entries changed after removing signal; quit the app, review its MCP settings, and retry")
		}
		before = now
	}
	return connectAppEdit(ctx, a, before, home, cli, false, args)
}

// This is verification, not a transaction over a file the app owns. Never
// stage its bytes elsewhere, replay an old entry, or attempt to repair drift.
func connectAppEdit(ctx context.Context, a connectAdapter, before connectState, home, cli string, remove bool, args []string) error {
	now, err := a.read()
	if err != nil {
		return err
	}
	if now.file.path != before.file.path || now.legacy != before.legacy ||
		!reflect.DeepEqual(now.entry, before.entry) || !reflect.DeepEqual(now.others, before.others) {
		return before.file.problem("MCP entries changed while Beacon was checking them; quit the app, review its MCP settings, and retry")
	}
	if _, err := runConnectCLI(ctx, home, cli, args...); err != nil {
		return fmt.Errorf("%q: quit the app if it is running; %w", before.file.path, err)
	}
	after, err := a.read()
	if err != nil {
		return fmt.Errorf("%q: app command exited 0 but Beacon could not verify its write; quit the app, review the MCP config and retry (Beacon made no repair): %w", before.file.path, err)
	}
	// read() already refused two files. On OpenCode's first add the app
	// chooses the filename; otherwise require the same config path.
	pathOK := now.file.path == after.file.path || !remove && now.file.info == nil &&
		after.file.info != nil && now.firstWriteAlternative == after.file.path
	if !pathOK || (remove && after.entry != nil) || (!remove && !after.match) {
		return before.file.problem("app command exited 0 but Beacon could not verify the expected signal entry; quit the app, review its MCP config and retry (Beacon made no repair)")
	}
	if !reflect.DeepEqual(before.others, after.others) {
		return before.file.problem("app command exited 0 but another MCP server entry changed; quit the app, review its user and project MCP settings, and retry (Beacon made no repair)")
	}
	return nil
}
