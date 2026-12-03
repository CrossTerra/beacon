package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func connectDesktopTestPath(h connectTestHome) string {
	return filepath.Join(h.home, "Library/Application Support/Claude/claude_desktop_config.json")
}

func TestConnectClaudeDesktopFirstRun(t *testing.T) {
	h := newConnectTestHomeAt(t, filepath.Join(t.TempDir(), `space and "quote"`), "/usr/bin:/bin")
	path := connectDesktopTestPath(h)
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("expected no Claude Desktop config directory")
	}
	t.Setenv("CONNECT_SECRET", connectSecondSecret)
	const next = "\nWhen I say \"Start Signal\", and at the start of each conversation, call the signal start_session tool.\n"
	if out, err := h.runForOS(t, "darwin", probeConnectBeacon, "claude-desktop"); err != nil ||
		!strings.Contains(out, "connected user-level signal") || !strings.Contains(out, next) {
		t.Fatalf("first run: %s", out)
	}
	before := connectTestRead(t, path)
	var doc connectObject
	want := connectObject{"mcpServers": connectObject{"signal": connectObject{"command": h.beacon, "args": []any{"mcp"}}}}
	if !filepath.IsAbs(h.beacon) || json.Unmarshal([]byte(before), &doc) != nil || !reflect.DeepEqual(doc, want) {
		t.Fatal("config must contain only signal with the absolute executable and exactly one mcp argument")
	}
	for file, mode := range map[string]os.FileMode{dir: 0700, path: 0600} {
		if info, err := os.Stat(file); err != nil || info.Mode().Perm() != mode {
			t.Fatalf("unexpected permissions for %s: %v (%v)", file, info, err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := h.runForOS(t, "darwin", nil, "claude-desktop"); err != nil ||
		!strings.Contains(out, "already connected") || !strings.Contains(out, next) {
		t.Fatalf("second run: %s", out)
	}
	if now, err := os.Stat(path); err != nil || !os.SameFile(info, now) || connectTestRead(t, path) != before {
		t.Fatal("idempotent run rewrote the config")
	}
}

func TestConnectClaudeDesktopMerge(t *testing.T) {
	const other = `"other": {"command":"/usr/bin/false", "env":{"TOKEN":"` + connectSecondSecret + `"}}`
	for _, tc := range []struct{ name, prefix, insert, suffix string }{
		{"existing servers", "{\r\n  \"setting\" : [9007199254740993, \"\\u0061\"],\r\n  \"mcpServers\": {" + other, ", @ENTRY@", "\r\n  },\r\n  \"after\": true\r\n}\r\n"},
		{"empty servers", `{"mcpServers":{`, "@ENTRY@", ` }, "setting":true}`},
		{"missing servers", `{"setting":{"mcpServers":{"notTopLevel":true}}`, `, "mcpServers":{@ENTRY@}`, ` }`},
		{"empty config", "  {", `"mcpServers":{@ENTRY@}`, "\n}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newConnectTestHome(t)
			path := connectDesktopTestPath(h)
			connectTestWrite(t, path, tc.prefix+tc.suffix, 0640)
			if out, err := h.runForOS(t, "darwin", probeConnectBeacon, "claude-desktop"); err != nil {
				t.Fatalf("merge: %s", out)
			}
			command, _ := json.Marshal(h.beacon)
			entry := `"signal":{"command":` + string(command) + `,"args":["mcp"]}`
			if got := connectTestRead(t, path); got != tc.prefix+strings.ReplaceAll(tc.insert, "@ENTRY@", entry)+tc.suffix {
				t.Fatal("merge did not preserve the existing bytes")
			}
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0640 {
				t.Fatal("merge changed existing file mode")
			}
		})
	}
}

func TestConnectClaudeDesktopRefuses(t *testing.T) {
	for _, tc := range []struct{ name, seed, want string }{
		{"different signal", `{"mcpServers":{"signal":{"command":"/usr/bin/false","args":["mcp"],"env":{"TOKEN":"` + connectSecondSecret + `"}}}}`, "has a different user-level signal entry"},
		{"malformed", `{"mcpServers":{"signal":`, "cannot safely parse config"},
		{"empty file", "", "cannot safely parse config"},
		{"trailing comma", `{"mcpServers":{},}`, "cannot safely parse config"},
		{"duplicate", `{"mcpServers":{},"mcpServers":{}}`, "cannot safely parse config"},
		{"unsupported layout", `{"mcpServers":null}`, "unsupported Claude Desktop MCP layout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newConnectTestHome(t)
			path := connectDesktopTestPath(h)
			connectTestWrite(t, path, tc.seed, 0600)
			if out, err := h.runForOS(t, "darwin", nil, "claude-desktop"); err == nil ||
				!strings.Contains(out, tc.want) || !strings.Contains(out, path) || strings.Contains(out, "--replace") {
				t.Fatalf("unexpected refusal: %s", out)
			}
			if connectTestRead(t, path) != tc.seed {
				t.Fatal("refusal changed the file")
			}
		})
	}
}

func TestConnectClaudeDesktopPlatformAndFlags(t *testing.T) {
	for _, tc := range []struct {
		goos, want string
		args       []string
	}{
		{"linux", "only on macOS", []string{"claude-desktop"}},
		{"windows", "only on macOS", []string{"claude-desktop"}},
		{"darwin", "does not support --replace", []string{"claude-desktop", "--replace"}},
		{"darwin", "does not support --replace or --remove", []string{"--remove", "claude-desktop"}},
	} {
		// Refuse before even looking for the installed binary or config.
		if err := connect(context.Background(), tc.args, tc.goos, "", "", nil, nil, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s %v: %v", tc.goos, tc.args, err)
		}
	}
}
