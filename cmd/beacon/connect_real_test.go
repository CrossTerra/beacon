package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestConnectRealApps(t *testing.T) {
	if os.Getenv("BEACON_TEST_CONNECT_APPS") != "1" {
		t.Skip("set BEACON_TEST_CONNECT_APPS=1 to check the installed apps in isolated temporary homes")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("this opt-in real-app check requires macOS sandbox-exec")
	}
	actualHome, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(actualHome) {
		t.Fatal("cannot determine the real home to protect it")
	}
	for _, name := range []string{"opencode", "claude", "codex"} {
		t.Run(name, func(t *testing.T) {
			cli := findConnectCLI(actualHome, name)
			if cli == "" {
				t.Fatalf("%s CLI not installed", name)
			}
			root := t.TempDir()
			root, err := filepath.EvalSymlinks(root)
			if err != nil || root == actualHome || strings.HasPrefix(root, actualHome+"/") {
				t.Fatal("refusing to run real apps without a temporary home outside the real home")
			}
			h := newConnectTestHomeAt(t, root, os.Getenv("PATH"))
			policy := filepath.Join(h.root, "guard.sb")
			connectTestWrite(t, policy, fmt.Sprintf(`(version 1)
(allow default)
(deny network*)
(deny mach-lookup (global-name "com.apple.securityd") (global-name "com.apple.SecurityServer") (global-name "com.apple.security.agent"))
(deny file-write* (subpath %q))
(deny file-read* (literal %q) (subpath %q) (subpath %q) (subpath %q) (subpath %q))
`, actualHome, filepath.Join(actualHome, ".claude.json"), filepath.Join(actualHome, ".claude"),
				filepath.Join(actualHome, ".codex"), filepath.Join(actualHome, ".config/opencode"), filepath.Join(actualHome, "Library/Application Support/Claude")), 0600)
			wrapper := filepath.Join(h.bin, name)
			// The guard is in the same invocation as exec, including version
			// and removal. Never pass the parent process's auth environment.
			connectTestWrite(t, wrapper, fmt.Sprintf(`#!/bin/sh
[ "$HOME" = %s ] && [ "$XDG_CONFIG_HOME" = %s ] && [ "$CLAUDE_CONFIG_DIR" = %s ] && [ "$CODEX_HOME" = %s ] && [ -d "$HOME" ] && [ -d "$XDG_CONFIG_HOME" ] && [ -d "$CLAUDE_CONFIG_DIR" ] && [ -d "$CODEX_HOME" ] || exit 99
exec /usr/bin/sandbox-exec -f %s "$@" </dev/null
`, connectShellCommand(h.home, nil), connectShellCommand(h.xdg, nil), connectShellCommand(h.claude, nil), connectShellCommand(h.codex, nil), connectShellCommand(policy, []string{cli})), 0700)
			switch name {
			case "opencode":
				connectTestWrite(t, filepath.Join(h.xdg, "opencode/opencode.jsonc"), h.fixture(t, "opencode-before.jsonc"), 0600)
			case "claude":
				connectTestWrite(t, filepath.Join(h.claude, ".claude.json"), h.fixture(t, "claude-before.json"), 0600)
			case "codex":
				if _, err := runConnectCLI(context.Background(), h.home, wrapper, "mcp", "add", "signal", "--", h.beacon, "mcp"); err != nil {
					t.Fatal(err)
				}
				if got := connectTestRead(t, filepath.Join(h.codex, "config.toml")); got != h.fixture(t, "codex-cli.toml") {
					t.Fatal("Codex CLI's generated entry no longer matches its fixture")
				}
			}
			args := []string{name}
			if name == "codex" {
				args = append(args, "--replace")
			}
			if out, err := h.run(t, args...); err != nil {
				t.Fatalf("add: %s", out)
			}
			if out, err := h.run(t, name); err != nil || !strings.Contains(out, "already connected") {
				t.Fatalf("idempotence: %s", out)
			}
			if out, err := h.run(t, "--remove", name); err != nil || !strings.Contains(out, "removed") {
				t.Fatalf("remove: %s", out)
			}
		})
	}
}
