package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestConnectFirstRun(t *testing.T) {
	for _, name := range []string{"opencode/json", "opencode/jsonc", "opencode/both", "claude", "codex/missing-dir", "codex/empty-dir"} {
		t.Run(name, func(t *testing.T) {
			h := newConnectTestHome(t)
			app, variant, _ := strings.Cut(name, "/")
			var path string
			switch app {
			case "opencode":
				dir := filepath.Join(h.xdg, "opencode")
				path = filepath.Join(dir, "opencode.json")
				if variant == "jsonc" {
					path += "c"
					if err := os.Mkdir(dir, 0700); err != nil {
						t.Fatal(err)
					}
				}
				candidate := fmt.Sprintf(`{"mcp":{"servers":{"signal":{"type":"local","command":[%q,"mcp"]}}}}`, h.beacon)
				cli := filepath.Join(h.bin, app)
				script := fmt.Sprintf("#!/bin/sh\n[ \"$1\" != --version ] || { printf 'opencode v2.2.6\\n'; exit 0; }\nmkdir -p %s || exit 94\nprintf '%%s' %s > %s\n",
					connectShellCommand(dir, nil), connectShellCommand(candidate, nil), connectShellCommand(path, nil))
				if variant == "both" {
					script += "cp " + connectShellCommand(path, []string{path + "c"}) + "\n"
				}
				connectTestWrite(t, cli, script, 0700)
			case "claude":
				t.Setenv("CLAUDE_CONFIG_DIR", h.home)
				path = filepath.Join(h.home, ".claude.json")
				h.fakeCLI(t, app, path, fmt.Sprintf(`{"migrationVersion":13,"mcpServers":{"signal":{"type":"stdio","command":%q,"args":["mcp"],"env":{}}}}`, h.beacon),
					"mcp add --scope user signal -- "+h.beacon+" mcp", 0)
			case "codex":
				path = filepath.Join(h.codex, "config.toml")
				if variant == "missing-dir" {
					if err := os.Remove(h.codex); err != nil {
						t.Fatal(err)
					}
				}
				connectTestWrite(t, filepath.Join(h.bin, app), "#!/bin/sh\nexit 97\n", 0700) // presence only
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("config already exists")
			}
			out, err := h.run(t, app)
			if variant == "both" {
				if err == nil || !strings.Contains(out, "both") {
					t.Fatalf("accepted two config files: %s", out)
				}
				return
			}
			if err != nil {
				t.Fatalf("first run: %s", out)
			}
			if out, err := h.run(t, app); err != nil || !strings.Contains(out, "already connected") {
				t.Fatalf("did not verify the created file: %s", out)
			}
			if app == "codex" {
				assertConnectPrivateCodex(t, h.codex)
			}
		})
	}
}

func assertConnectPrivateCodex(t *testing.T, dir string) {
	t.Helper()
	for path, mode := range map[string]os.FileMode{dir: 0700, filepath.Join(dir, "config.toml"): 0600} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
			t.Fatalf("unexpected first-run permissions for %s", filepath.Base(path))
		}
	}
}

func TestConnectSymlink(t *testing.T) {
	for _, app := range []string{"claude", "codex", "opencode"} {
		t.Run(app, func(t *testing.T) {
			h := newConnectTestHome(t)
			paths := map[string]string{"claude": filepath.Join(h.claude, ".claude.json"), "codex": filepath.Join(h.codex, "config.toml"),
				"opencode": filepath.Join(h.xdg, "opencode/opencode.jsonc")}
			want := map[string]string{"claude": `"type":"stdio","command":`, "codex": `default_tools_approval_mode = "writes"`, "opencode": `"type":"local","command":[`}
			path := paths[app]
			target := filepath.Join(h.root, "managed-dotfile")
			connectTestWrite(t, target, connectSecondSecret, 0600)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			if app != "codex" {
				connectTestWrite(t, filepath.Join(h.bin, app), "#!/bin/sh\n[ \"$1\" = --version ] || exit 99\nprintf 'opencode v2.2.6\\n'\n", 0700)
			}
			if out, err := h.run(t, app); err == nil || !strings.Contains(out, path) ||
				!strings.Contains(out, "Beacon does not follow symlinked config files") || !strings.Contains(out, "by hand") ||
				!strings.Contains(out, h.beacon) || !strings.Contains(out, want[app]) {
				t.Fatalf("missing manual entry guidance: %s", out)
			}
			if got, err := os.Readlink(path); err != nil || got != target || connectTestRead(t, target) != connectSecondSecret {
				t.Fatal("followed or replaced the symlink")
			}
		})
	}
}

func TestConnectCodexCRLF(t *testing.T) {
	h := newConnectTestHome(t)
	path := filepath.Join(h.codex, "config.toml")
	const prefix = "# my config\r\nmodel = 'fixture'\r\n"
	const signal = "[mcp_servers.signal]\r\ncommand = '/old'\r\nargs = ['mcp']\r\n"
	const other = "[mcp_servers.signal2]\r\ncommand = '/other'\r\nargs = ['leave alone']\r\n"
	const env = "[mcp_servers.signal.env]\r\nOLD_TOKEN = '" + connectSecondSecret + "'\r\n"
	connectTestWrite(t, path, prefix+signal+other+env, 0640)
	if out, err := h.run(t, "codex", "--replace"); err != nil {
		t.Fatalf("replacement with an env subtable: %s", out)
	}
	want := prefix + other + strings.ReplaceAll(connectCodexEntry(h.beacon), "\n", "\r\n")
	if connectTestRead(t, path) != want {
		t.Fatal("did not preserve CRLF and signal2 while deleting the old signal table and subtable")
	}
	if out, err := h.run(t, "--remove", "codex"); err != nil {
		t.Fatalf("remove: %s", out)
	}
	if connectTestRead(t, path) != prefix+other {
		t.Fatal("removal changed another server or line endings")
	}
}

func TestConnectOfflineRemove(t *testing.T) {
	for _, app := range []string{"claude", "codex", "opencode"} {
		t.Run(app, func(t *testing.T) {
			h := newConnectTestHome(t)
			mark := filepath.Join(h.root, "probe-started")
			h.writeBeacon(t, fmt.Sprintf("touch %s; exit 99\n", connectShellCommand(mark, nil)))
			switch app {
			case "claude":
				path := filepath.Join(h.claude, ".claude.json")
				connectTestWrite(t, path, h.fixture(t, "claude-after.json"), 0600)
				h.fakeCLI(t, "claude", path, h.fixture(t, "claude-before.json"), "mcp remove --scope user signal", 0)
			case "codex":
				connectTestWrite(t, filepath.Join(h.codex, "config.toml"), connectCodexEntry(h.beacon), 0600)
			case "opencode":
				path := filepath.Join(h.xdg, "opencode/opencode.jsonc")
				connectTestWrite(t, path, h.fixture(t, "opencode-after.jsonc"), 0600)
				h.fakeCLI(t, "opencode", path, "", "must not edit via CLI", 99)
			}
			if out, err := h.run(t, "--remove", app); err != nil || !strings.Contains(out, "removed user-level signal") {
				t.Fatalf("offline removal failed: %s", out)
			}
			if out, err := h.run(t, "--remove", app); err != nil || !strings.Contains(out, "no user-level signal") {
				t.Fatalf("entry was not removed: %s", out)
			}
			if _, err := os.Stat(mark); !os.IsNotExist(err) {
				t.Fatal("offline removal started the MCP probe")
			}
		})
	}
}

func TestConnectHalfReplace(t *testing.T) {
	for _, app := range []string{"claude", "opencode"} {
		t.Run(app, func(t *testing.T) {
			h := newConnectTestHome(t)
			var path, old, empty string
			if app == "claude" {
				path = filepath.Join(h.claude, ".claude.json")
				old = `{"mcpServers":{"signal":{"type":"http","url":"https://fixture.invalid","headers":{"Authorization":"Bearer ` + connectFixtureKey + `"}}}}`
				empty = `{"mcpServers":{}}`
			} else {
				path = filepath.Join(h.xdg, "opencode/opencode.json")
				old = `{"mcp":{"servers":{"signal":{"type":"remote","url":"https://fixture.invalid","headers":{"Authorization":"Bearer ` + connectFixtureKey + `"}}}}}`
				empty = `{"mcp":{"servers":{}}}`
			}
			connectTestWrite(t, path, old, 0600)
			script := fmt.Sprintf(`#!/bin/sh
case "$1 $2" in
  '--version ') printf 'opencode v2.2.6\n'; exit 0 ;;
  'mcp remove') printf '%%s' %s > %s; exit 0 ;;
  'mcp add') printf '%%s\n' '%s' >&2; exit 19 ;;
  *) exit 98 ;;
esac
`, connectShellCommand(empty, nil), connectShellCommand(path, nil), connectSecondSecret)
			connectTestWrite(t, filepath.Join(h.bin, app), script, 0700)
			out, err := h.run(t, app, "--replace")
			if err == nil || !strings.Contains(out, "exit status 19") || !strings.Contains(out, "the old signal entry was removed") ||
				!strings.Contains(out, "run `beacon connect "+app+"` again to finish") ||
				!strings.Contains(out, "does not revoke its plaintext Signal key") {
				t.Fatalf("did not explain incomplete replacement: %s", out)
			}
			if connectTestRead(t, path) != empty {
				t.Fatal("old signal was not removed or was restored")
			}
		})
	}
}

func TestConnectClaudeChangesDuringProbe(t *testing.T) {
	for _, mcpChange := range []bool{false, true} {
		t.Run(fmt.Sprint(mcpChange), func(t *testing.T) {
			h := newConnectTestHome(t)
			path := filepath.Join(h.claude, ".claude.json")
			seed := h.fixture(t, "claude-before.json")
			connectTestWrite(t, path, seed, 0600)
			changed := strings.Replace(seed, `"someSetting": "keep"`, `"someSetting": "other"`, 1)
			if mcpChange {
				changed = strings.Replace(changed, "https://fixture.invalid", "https://changed.invalid", 1)
			}
			pending := filepath.Join(h.claude, "app-rewrite")
			connectTestWrite(t, pending, changed, 0600)
			h.writeBeacon(t, fmt.Sprintf("/bin/mv %s || exit 93\nprintf '%%s\\n' '%s'\nIFS= read -r line\nIFS= read -r line\n",
				connectShellCommand(pending, []string{path}), connectResultFixture))
			record := h.fakeCLI(t, "claude", path, h.fixture(t, "claude-after.json"), "mcp add --scope user signal -- "+h.beacon+" mcp", 0)
			out, err := h.run(t, "claude")
			if mcpChange {
				if err == nil || !strings.Contains(out, "MCP entries changed") || !strings.Contains(out, "quit the app") {
					t.Fatalf("did not refuse MCP drift: %s", out)
				}
				if _, err := os.Stat(record); !os.IsNotExist(err) || connectTestRead(t, path) != changed {
					t.Fatal("overwrote an MCP edit made during the probe")
				}
			} else if err != nil {
				t.Fatalf("unrelated bookkeeping blocked connect: %s", out)
			}
		})
	}
}

func TestConnectReadOnly(t *testing.T) {
	h := newConnectTestHome(t)
	path := filepath.Join(h.codex, "config.toml")
	seed := connectCodexEntry(h.beacon)
	connectTestWrite(t, path, seed, 0400)
	if out, err := h.run(t, "--remove", "codex"); err == nil || !strings.Contains(out, "read-only for its owner") {
		t.Fatalf("did not refuse read-only file: %s", out)
	}
	if connectTestRead(t, path) != seed {
		t.Fatal("replaced a read-only file")
	}
}

func TestConnectStaleStages(t *testing.T) {
	h := newConnectTestHome(t)
	path := filepath.Join(h.codex, "config.toml")
	stale := filepath.Join(h.codex, ".beacon-connect-config.toml-"+strings.Repeat("a", 32))
	link := filepath.Join(h.codex, ".beacon-connect-config.toml-"+strings.Repeat("b", 32))
	other := filepath.Join(h.codex, ".beacon-connect-other.json-"+strings.Repeat("c", 32))
	connectTestWrite(t, path, connectCodexEntry(h.beacon), 0600)
	connectTestWrite(t, stale, connectSecondSecret, 0600)
	connectTestWrite(t, other, connectSecondSecret, 0600)
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(h.codex)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if out, err := h.run(t, "--remove", "codex"); err == nil || !strings.Contains(out, "could not lock") {
		t.Fatalf("did not protect active staging: %s", out)
	}
	if connectTestRead(t, stale) != connectSecondSecret {
		t.Fatal("active stage was changed while another writer held the lock")
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := h.run(t, "--remove", "codex"); err != nil {
		t.Fatalf("later edit did not clean stale staging: %s", out)
	}
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Fatal("stale stage survived")
	}
	if got, err := os.Readlink(link); err != nil || got != other || connectTestRead(t, other) != connectSecondSecret {
		t.Fatal("stale cleanup touched a symlink or an unrelated file")
	}
}
