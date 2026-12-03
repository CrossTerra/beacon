package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const connectSecondSecret = "fixture-second-server-secret"
const connectCommandSecret = "sk-ant-fixture-command-secret"
const connectArgumentSecret = "sk-ant-fixture-argument-secret"
const connectKeyID = "01m6a6ft00e40r2081040g2086"
const connectFixtureKey = "sig_" + connectKeyID + "_hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh"
const connectResultFixture = `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"beacon","version":"1"}}}`

type connectTestHome struct{ root, home, xdg, claude, codex, bin, beacon string }

func newConnectTestHome(t *testing.T) connectTestHome {
	t.Helper()
	return newConnectTestHomeAt(t, t.TempDir(), "/usr/bin:/bin")
}

func newConnectTestHomeAt(t *testing.T, root, path string) connectTestHome {
	t.Helper()
	h := connectTestHome{root: root, home: filepath.Join(root, "home"), xdg: filepath.Join(root, "xdg"),
		claude: filepath.Join(root, "claude"), codex: filepath.Join(root, "codex"), bin: filepath.Join(root, "bin")}
	h.beacon = filepath.Join(h.home, ".local/bin/beacon")
	for name, dir := range map[string]string{"HOME": h.home, "XDG_CONFIG_HOME": h.xdg, "CLAUDE_CONFIG_DIR": h.claude,
		"CODEX_HOME": h.codex, "XDG_DATA_HOME": filepath.Join(root, "data"), "XDG_CACHE_HOME": filepath.Join(root, "cache"),
		"XDG_STATE_HOME": filepath.Join(root, "state"), "TMPDIR": filepath.Join(root, "tmp")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(name, dir)
	}
	t.Setenv("PATH", h.bin+":"+path)
	// The fake Beacon can only return a synthetic initialize response.
	h.writeBeacon(t, fmt.Sprintf(`
[ "$#" = 1 ] && [ "$1" = mcp ] && [ "$HOME" = %s ] && [ "$PATH" = /usr/bin:/bin ] && [ "$LANG" = C ] && [ -z "${CLAUDE_CONFIG_DIR+x}${CODEX_HOME+x}${XDG_CONFIG_HOME+x}${XDG_STATE_HOME+x}${CONNECT_SECRET+x}" ] || exit 89
IFS= read -r line || exit 90
[ "$line" = %s ] || exit 91
printf '%%s\n' '%s'
IFS= read -r initialized || exit 92
`, connectShellCommand(h.home, nil), connectShellCommand(connectInitialize, nil), connectResultFixture))
	return h
}

func (h connectTestHome) writeBeacon(t *testing.T, body string) {
	t.Helper()
	connectTestWrite(t, h.beacon, "#!/bin/sh\n"+body, 0700)
}

func (h connectTestHome) run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return h.runWithProbe(t, probeConnectBeacon, args...)
}

func (h connectTestHome) runWithProbe(t *testing.T, probe connectProbe, args ...string) (string, error) {
	t.Helper()
	return h.runForOS(t, runtime.GOOS, probe, args...)
}

func (h connectTestHome) runForOS(t *testing.T, goos string, probe connectProbe, args ...string) (string, error) {
	t.Helper()
	var out, stderr bytes.Buffer
	err := connect(context.Background(), args, goos, h.home, h.beacon, &out, &stderr, probe)
	text := out.String() + stderr.String()
	if err != nil {
		text += err.Error()
	}
	for _, secret := range []string{connectSecondSecret, connectFixtureKey, connectCommandSecret, connectArgumentSecret, "fixture-env-value", "fixture-header-value", "fixture-url-token", "fixture-url-password", "fixture-arg-value"} {
		if strings.Contains(text, secret) {
			t.Fatal("connect output exposed fixture secret")
		}
	}
	return text, err
}

func connectTestWrite(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	// Seed the exact mode that the permission-preservation tests expect under either umask.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func connectTestRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (h connectTestHome) fixture(t *testing.T, name string) string {
	t.Helper()
	b, _ := json.Marshal(h.beacon)
	return strings.ReplaceAll(connectTestRead(t, filepath.Join("testdata/connect", name)), "@BEACON@", string(b))
}

func (h connectTestHome) fakeCLI(t *testing.T, name, path, candidate, args string, exit int) string {
	t.Helper()
	input := filepath.Join(h.root, "candidate")
	record := filepath.Join(h.root, "args")
	connectTestWrite(t, input, candidate, 0600)
	script := fmt.Sprintf(`#!/bin/sh
if [ "$#" = 1 ] && [ "$1" = --version ]; then printf 'opencode v2.2.6\n'; exit 0; fi
if IFS= read -r line; then exit 31; fi
[ "$*" = %s ] && [ -z "${CONNECT_SECRET+x}" ] || exit 32
printf '%%s\n' "$@" >> %s
umask 077
/bin/cat %s > %s
printf '%%s\n' '%s'
printf '%%s\n' '%s' >&2
exit %d
`, connectShellCommand(args, nil), connectShellCommand(record, nil), connectShellCommand(input, nil), connectShellCommand(path, nil), connectSecondSecret, connectFixtureKey, exit)
	connectTestWrite(t, filepath.Join(h.bin, name), script, 0700)
	t.Setenv("CONNECT_SECRET", connectSecondSecret)
	return record
}

func TestConnectClaudeNative(t *testing.T) {
	for _, test := range []struct {
		name, want string
		edit       func(string) string
		exit       int
	}{
		{"bookkeeping", "connected user-level signal", func(s string) string { return s }, 0},
		{"other changed", "another MCP server entry changed", func(s string) string {
			return strings.ReplaceAll(s, "https://fixture.invalid", "https://changed.invalid")
		}, 0},
		{"other missing", "another MCP server entry changed", func(s string) string {
			return strings.ReplaceAll(s, `"other": { "type": "http", "url": "https://fixture.invalid", "headers": { "Authorization": "fixture-second-server-secret" } },`, "")
		}, 0},
		{"other added", "another MCP server entry changed", func(s string) string {
			return strings.ReplaceAll(s, `    "other":`, `    "extra": {"type":"stdio","command":"/usr/bin/false"}, "other":`)
		}, 0},
		{"project changed", "another MCP server entry changed", func(s string) string {
			return strings.ReplaceAll(s, "/usr/bin/false", "/usr/bin/true")
		}, 0},
		{"signal wrong", "could not verify the expected signal entry", func(s string) string {
			return strings.ReplaceAll(s, `["mcp"]`, `["fixture-arg-value"]`)
		}, 0},
		{"native exit", "exit status 19", func(s string) string { return s }, 19},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newConnectTestHome(t)
			path := filepath.Join(h.claude, ".claude.json")
			seed := h.fixture(t, "claude-before.json")
			connectTestWrite(t, path, seed, 0600)
			candidate := test.edit(h.fixture(t, "claude-after.json"))
			record := h.fakeCLI(t, "claude", path, candidate, "mcp add --scope user signal -- "+h.beacon+" mcp", test.exit)
			out, err := h.run(t, "claude")
			if (err == nil) != (test.name == "bookkeeping") || !strings.Contains(out, test.want) || !strings.Contains(out, "1 project(s)") {
				t.Fatalf("unexpected connect result: %s", out)
			}
			if err != nil && !strings.Contains(out, path) {
				t.Fatal("failure did not name the file")
			}
			if got := connectTestRead(t, path); got != candidate {
				t.Fatal("attempted to repair app-owned config")
			}
			if got := connectTestRead(t, record); got != "mcp\nadd\n--scope\nuser\nsignal\n--\n"+h.beacon+"\nmcp\n" {
				t.Fatal("wrong CLI arguments")
			}
			if test.name == "bookkeeping" {
				h.writeBeacon(t, "exit 81\n") // a no-op must not need a new preflight
				out, err := h.run(t, "claude")
				if err != nil || !strings.Contains(out, "already connected") || connectTestRead(t, path) != candidate {
					t.Fatalf("idempotence: %s", out)
				}
				if connectTestRead(t, record) != "mcp\nadd\n--scope\nuser\nsignal\n--\n"+h.beacon+"\nmcp\n" {
					t.Fatal("ran Claude again on an identical entry")
				}
			}
		})
	}
}

func TestConnectOpenCodeNativeAndRemove(t *testing.T) {
	h := newConnectTestHome(t)
	path := filepath.Join(h.xdg, "opencode/opencode.jsonc")
	connectTestWrite(t, path, h.fixture(t, "opencode-before.jsonc"), 0640)
	after := h.fixture(t, "opencode-after.jsonc")
	h.fakeCLI(t, "opencode", path, after, "mcp add signal --global -- "+h.beacon+" mcp", 0)
	if out, err := h.run(t, "opencode"); err != nil || !strings.Contains(out, "`/mcps`") {
		t.Fatalf("add: %s", out)
	}
	if out, err := h.run(t, "opencode"); err != nil || !strings.Contains(out, "already connected") {
		t.Fatalf("idempotence: %s", out)
	}
	if out, err := h.run(t, "--remove", "opencode"); err != nil || !strings.Contains(out, "removed") {
		t.Fatalf("remove: %s", out)
	}
	const golden = `{
  // user config comment
  "username": "fixture",
  "mcp": {
    // mcp comment
    "servers": {
      // server comment
      "other": {
        "type": "local",
        "command": [
          "/usr/bin/false"
        ],
        "disabled": true
      },
` + "      " + `
    },
  },
}
`
	if got := connectTestRead(t, path); got != golden {
		t.Fatalf("wrong byte edit: %q", got)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0640 {
		t.Fatal("permissions changed")
	}
}

func TestConnectOpenCodeLegacy(t *testing.T) {
	h := newConnectTestHome(t)
	path := filepath.Join(h.xdg, "opencode/opencode.jsonc")
	before := `{"mcp": {"legacy-other": {"enabled": false}, /* preserve */ "signal": {"type":"remote","url":"https://fixture.invalid/fixture-url-token","headers":{"Authorization":"Bearer ` + connectFixtureKey + `"}} /* comma in comment, */ }}`
	connectTestWrite(t, path, before, 0600)
	clean := `{"mcp": {"legacy-other": {"enabled": false} /* preserve */  /* comma in comment, */ }}`
	after := strings.Replace(clean, `"legacy-other":`, `"servers":{"signal":{"type":"local","command":[`+fmt.Sprintf("%q", h.beacon)+`,"mcp"]}},"legacy-other":`, 1)
	h.fakeCLI(t, "opencode", path, after, "mcp add signal --global -- "+h.beacon+" mcp", 0)
	if out, err := h.run(t, "opencode"); err == nil || !strings.Contains(out, "host \"fixture.invalid\"") || !strings.Contains(out, "key_"+connectKeyID) {
		t.Fatalf("legacy refusal: %s", out)
	}
	if out, err := h.run(t, "opencode", "--replace"); err != nil || !strings.Contains(out, "Revoke key_"+connectKeyID) {
		t.Fatalf("legacy replace: %s", out)
	}
}

func TestConnectCodexBytes(t *testing.T) {
	h := newConnectTestHome(t)
	path := filepath.Join(h.codex, "config.toml")
	seed := "# settings\nmodel = \"fixture\"\n[[something]]\ntext = '''\n[mcp_servers.signal]\n'''\n[mcp_servers.\"other\"]\nurl = 'https://fixture.invalid'\nhttp_headers = { Authorization = '" + connectSecondSecret + "' }"
	connectTestWrite(t, path, seed, 0640)
	golden := seed + "\n" + h.fixture(t, "codex-cli.toml") + "default_tools_approval_mode = \"writes\"\n"
	if out, err := h.run(t, "codex"); err != nil {
		t.Fatalf("add: %s", out)
	}
	if connectTestRead(t, path) != golden {
		t.Fatal("unexpected bytes after add")
	}
	if out, err := h.run(t, "codex"); err != nil || !strings.Contains(out, "already connected") {
		t.Fatalf("idempotence: %s", out)
	}
	if out, err := h.run(t, "--remove", "codex"); err != nil {
		t.Fatalf("remove: %s", out)
	}
	if connectTestRead(t, path) != seed+"\n" {
		t.Fatal("unexpected bytes after remove")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0640 {
		t.Fatal("permissions changed")
	}
}

func TestConnectCodexReplaceRefusals(t *testing.T) {
	for _, seed := range []string{
		`mcp_servers = {signal = {command = '/old', args = ['fixture-arg-value']}}`,
		`mcp_servers.signal.command = '/old'`,
		"[mcp_servers]\nsignal.command = '/old'\n",
	} {
		h := newConnectTestHome(t)
		path := filepath.Join(h.codex, "config.toml")
		connectTestWrite(t, path, seed, 0600)
		if out, err := h.run(t, "codex", "--replace"); err == nil || !strings.Contains(out, "inline table or dotted assignment") || !strings.Contains(out, path) {
			t.Fatalf("unsafe edit not refused: %s", out)
		}
		if connectTestRead(t, path) != seed {
			t.Fatal("changed unsupported file")
		}
	}
}

func TestConnectPreflight(t *testing.T) {
	for _, tc := range []struct{ reason, next string }{
		{"not_paired", "beacon setup --pair"}, {"identity_mismatch", "original account"},
		{"signal_unauthorized", "did not authorize"}, {"signal_unreachable", "this network"},
		{"conflict", "close vault editors"}, {"signal_response_error", "Signal did not accept the request; try again, and if it repeats, pair again or ask your Signal administrator"},
		{"invalid_request", "sent a request that was rejected"}, {"future_reason", "reason: future_reason"}, {"unknown", "reason: unknown"},
		{connectFixtureKey, "did not initialize"}, {connectCommandSecret, "did not initialize"}, {"old", "does not have the mcp command; update Beacon"},
	} {
		t.Run(tc.next, func(t *testing.T) {
			h := newConnectTestHome(t)
			path := filepath.Join(h.codex, "config.toml")
			seed := "# don't write an entry\n"
			connectTestWrite(t, path, seed, 0600)
			if tc.reason == "old" {
				h.writeBeacon(t, `printf '%s\n' 'beacon: unknown command "mcp"' >&2; exit 2`)
			} else {
				h.writeBeacon(t, fmt.Sprintf(`printf '%%s\n' '{"jsonrpc":"2.0","id":1,"error":{"message":"%s","data":{"reason":"%s"}}}'`, connectSecondSecret, tc.reason))
			}
			if out, err := h.run(t, "codex"); err == nil || !strings.Contains(out, tc.next) {
				t.Fatalf("preflight: %s", out)
			} else if tc.reason != "old" && strings.Contains(out, "update Beacon") {
				t.Fatal("diagnosed an older build without evidence")
			}
			if connectTestRead(t, path) != seed {
				t.Fatal("wrote before successful initialize")
			}
		})
	}
}

func TestConnectProbeTimeout(t *testing.T) {
	h := newConnectTestHome(t)
	path := filepath.Join(h.codex, "config.toml")
	const seed = "# don't write an entry\n"
	connectTestWrite(t, path, seed, 0600)
	// Keep stdio open with no answer until the probe's deadline; no child sleeps.
	h.writeBeacon(t, `printf '%s\n' 'beacon: unknown command "mcp"' >&2
IFS= read -r initialize
IFS= read -r more`)
	probe := func(ctx context.Context, home, binary string) error {
		return probeConnectBeaconWithin(ctx, home, binary, "linux", 50*time.Millisecond)
	}
	out, err := h.runWithProbe(t, probe, "codex")
	const want = "Signal did not answer in time; nothing was changed. Check the connection and run the command again."
	if err == nil || err.Error() != want || out != "Checking that Beacon can reach Signal…\n"+want {
		t.Fatalf("incorrect timeout diagnostic: %s", out)
	}
	if connectTestRead(t, path) != seed {
		t.Fatal("timed out but changed the config")
	}
}

func TestConnectProbeCustomState(t *testing.T) {
	const custom = `Beacon is paired in a custom state directory that apps started without XDG_STATE_HOME will not find. Pair again in the default location, or add the entry by hand with --state-dir "$XDG_STATE_HOME/beacon".`
	const notPaired = "this Beacon is not paired; get a pairing code from Signal and run `beacon setup --pair`, then retry"
	const timeout = "Signal did not answer in time; nothing was changed. Check the connection and run the command again."
	for _, tc := range []struct {
		name, goos, base, want, calls, response string
	}{
		{"custom", "linux", "custom", custom, "minimal\ncustom\n", "success"},
		{"unset", "linux", "", notPaired, "minimal\n", "success"},
		{"default", "linux", "default", notPaired, "minimal\n", "success"},
		{"relative", "linux", "relative", notPaired, "minimal\n", "success"},
		{"macOS", "darwin", "custom", notPaired, "minimal\n", "success"},
		{"diagnostic timeout", "linux", "custom", timeout, "minimal\ncustom\n", "hang"},
		{"diagnostic cannot run", "linux", "custom", notPaired, "minimal\ncustom\n", "exit"},
		{"diagnostic not paired", "linux", "custom", notPaired, "minimal\ncustom\n", mcpNotPaired},
		{"identity mismatch", "linux", "custom", custom, "minimal\ncustom\n", mcpIdentityMismatch},
		{"unauthorized", "linux", "custom", custom, "minimal\ncustom\n", mcpUnauthorized},
		{"unreachable", "linux", "custom", custom, "minimal\ncustom\n", mcpUnreachable},
		{"conflict", "linux", "custom", custom, "minimal\ncustom\n", mcpConflict},
		{"response error", "linux", "custom", custom, "minimal\ncustom\n", mcpResponseError},
		{"invalid request", "linux", "custom", custom, "minimal\ncustom\n", mcpInvalidRequest},
		{"future reason", "linux", "custom", custom, "minimal\ncustom\n", "future_reason"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newConnectTestHome(t)
			base := tc.base
			switch base {
			case "custom":
				base = filepath.Join(h.root, "state")
			case "default":
				base = filepath.Join(h.home, ".local", "state") + "/."
			}
			t.Setenv("XDG_STATE_HOME", base)
			t.Setenv("CONNECT_SECRET", connectSecondSecret)
			path := filepath.Join(h.codex, "config.toml")
			const seed = "[mcp_servers.signal]\ncommand = '/old'\n"
			connectTestWrite(t, path, seed, 0600)
			calls := connectShellCommand(filepath.Join(h.root, "calls"), nil)
			var diagnostic string
			limit := time.Second
			switch tc.response {
			case "success":
				diagnostic = fmt.Sprintf("printf '%%s\\n' '%s'\n", connectResultFixture)
			case "hang": // wait for the deadline without writing a response
				// Both probe attempts include process startup; leave room on a busy race-test host.
				limit = 2 * time.Second
			case "exit":
				diagnostic = "exit 1"
			default:
				diagnostic = fmt.Sprintf(`printf '%%s\n' '{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"data":{"reason":%q}}}'`, tc.response)
			}
			h.writeBeacon(t, fmt.Sprintf(`
[ "$#" = 1 ] && [ "$1" = mcp ] && [ "$HOME" = %s ] && [ "$PATH" = /usr/bin:/bin ] && [ "$LANG" = C ] && [ -z "${XDG_CONFIG_HOME+x}${CONNECT_SECRET+x}" ] || exit 89
IFS= read -r initialize || exit 90
if [ -z "${XDG_STATE_HOME+x}" ]; then
  printf 'minimal\n' >> %s
  printf '%%s\n' '{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"data":{"reason":"not_paired"}}}'
else
  [ "$XDG_STATE_HOME" = %s ] || exit 91
  printf 'custom\n' >> %s
  %s
  IFS= read -r initialized
fi
`, connectShellCommand(h.home, nil), calls, connectShellCommand(base, nil), calls, diagnostic))
			probe := func(ctx context.Context, home, binary string) error {
				return probeConnectBeaconWithin(ctx, home, binary, tc.goos, limit)
			}
			out, err := h.runWithProbe(t, probe, "codex", "--replace")
			if err == nil || err.Error() != tc.want || out != "Checking that Beacon can reach Signal…\n"+tc.want {
				t.Fatalf("incorrect state diagnostic: %s", out)
			}
			if connectTestRead(t, filepath.Join(h.root, "calls")) != tc.calls {
				t.Fatal("unexpected probe attempts")
			}
			if connectTestRead(t, path) != seed {
				t.Fatal("diagnostic probe changed the config")
			}
		})
	}
}

func TestConnectChangedFile(t *testing.T) {
	h := newConnectTestHome(t)
	path := filepath.Join(h.codex, "config.toml")
	connectTestWrite(t, path, "# original", 0600)
	old, err := readConnectFile(path)
	if err != nil {
		t.Fatal(err)
	}
	connectTestWrite(t, path, "# written by another editor", 0600)
	if err := old.save([]byte("# candidate")); err == nil || !strings.Contains(err.Error(), "changed while") {
		t.Fatal("overwrote a newer edit")
	}
	if connectTestRead(t, path) != "# written by another editor" {
		t.Fatal("concurrent edit did not survive")
	}
	if files, err := os.ReadDir(h.codex); err != nil || len(files) != 1 {
		t.Fatal("left staging files behind")
	}
}

func TestConnectRedaction(t *testing.T) {
	h := newConnectTestHome(t)
	path := filepath.Join(h.claude, ".claude.json")
	const remote = `{"type":"http","url":"https://user:fixture-url-password@fixture.invalid/fixture-url-token?token=fixture-url-token","headers":{"Authorization":"Bearer ` + connectFixtureKey + `","X-Private":"fixture-header-value"}}`
	const local = `{"type":"stdio","command":"/usr/bin/false","args":["fixture-arg-value"],"env":{"SECRET":"fixture-env-value"}}`
	for _, entry := range []string{remote, local} {
		connectTestWrite(t, path, `{"mcpServers":{"signal":`+entry+`,"other":{"command":"`+connectSecondSecret+`"}}}`, 0600)
		// Locate only; no CLI edit or Beacon process on a refusal.
		connectTestWrite(t, filepath.Join(h.bin, "claude"), "#!/bin/sh\nexit 83\n", 0700)
		out, err := h.run(t, "claude")
		if err == nil || !strings.Contains(out, "--replace") {
			t.Fatalf("expected refusal: %s", out)
		}
		for _, want := range map[string][]string{remote: {`scheme https`, `host "fixture.invalid"`, `Authorization`, "key_" + connectKeyID},
			local: {`program "/usr/bin/false"`, `1 argument(s)`, `environment names SECRET`}}[entry] {
			if !strings.Contains(out, want) {
				t.Fatalf("missing redacted summary field %q", want)
			}
		}
	}
}

func TestConnectCommandRedaction(t *testing.T) {
	h := newConnectTestHome(t)
	path := filepath.Join(h.claude, ".claude.json")
	connectTestWrite(t, filepath.Join(h.bin, "claude"), "#!/bin/sh\nexit 83\n", 0700)
	for _, program := range []string{
		"/usr/bin/false --api-key " + connectCommandSecret,
		filepath.Join(h.root, connectCommandSecret), // allowlisted characters, but no regular file
		filepath.Join(h.root, "home"),               // exists, but not a regular file
		"/usr/bin/false",                            // display the program; never its arguments
	} {
		entry := fmt.Sprintf(`{"type":"stdio","command":%q,"args":[%q]}`, program, connectArgumentSecret)
		connectTestWrite(t, path, `{"mcpServers":{"signal":`+entry+`}}`, 0600)
		want := "a command Beacon will not display"
		if program == "/usr/bin/false" {
			want = `program "/usr/bin/false"`
		}
		if out, err := h.run(t, "claude"); err == nil || !strings.Contains(out, want) || !strings.Contains(out, "1 argument(s)") {
			t.Fatal("unexpected program summary")
		}
	}
}
