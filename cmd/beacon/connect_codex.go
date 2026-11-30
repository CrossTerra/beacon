package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/BurntSushi/toml"
)

type connectCodex struct{ home, binary, path string }

func (a *connectCodex) locate(_ context.Context) error {
	dir, err := connectConfigDir(a.home, "CODEX_HOME", ".codex")
	if err != nil {
		return err
	}
	if findConnectCLI(a.home, "codex") == "" {
		defaultDir := filepath.Join(a.home, ".codex")
		if !connectIsDir(dir) && !connectIsDir(defaultDir) {
			return errors.New("could not find Codex; install the Codex CLI or open Codex in the ChatGPT app once, then retry")
		}
	}
	a.path = filepath.Join(dir, "config.toml")
	return nil
}

func connectIsDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func (a *connectCodex) read() (connectState, error) {
	f, err := readConnectFile(a.path)
	if err != nil {
		return connectState{}, err
	}
	return a.parse(f)
}

func (a *connectCodex) parse(f connectFile) (connectState, error) {
	s := connectState{file: f, document: make(connectObject)}
	if _, err := toml.Decode(string(f.data), &s.document); err != nil {
		return s, f.problem("cannot safely parse Codex TOML; fix it in your editor and retry")
	}
	servers, isTable := connectTable(s.document, "mcp_servers")
	entry, entryIsTable := connectTable(servers, "signal")
	if !isTable || !entryIsTable {
		return s, f.problem("unsupported Codex MCP layout; inspect mcp_servers in your editor and retry")
	}
	s.entry = entry
	s.match = len(entry) == 3 && connectLocalArgs(entry, a.binary) && entry["default_tools_approval_mode"] == "writes"
	return s, nil
}

func (a *connectCodex) add(_ context.Context, before connectState, binary string) error {
	return a.edit(before, binary)
}

func (a *connectCodex) remove(_ context.Context, before connectState) error {
	return a.edit(before, "")
}

func (a *connectCodex) edit(before connectState, binary string) error {
	data := bytes.Clone(before.file.data)
	unsupported := before.file.problem("cannot isolate signal as its own TOML table; use a separate [mcp_servers.signal] table (not an inline table or dotted assignment) and retry")
	if before.entry != nil {
		var ok bool
		data, ok = stripConnectTOMLSignal(data)
		if !ok {
			return unsupported
		}
	}
	if binary != "" {
		eol := "\n"
		if i := bytes.IndexByte(before.file.data, '\n'); i > 0 && before.file.data[i-1] == '\r' {
			eol = "\r\n"
		}
		if len(data) > 0 && data[len(data)-1] != '\n' {
			data = append(data, eol...)
		}
		data = append(data, strings.ReplaceAll(connectCodexEntry(binary), "\n", eol)...)
	}
	candidate := before.file
	candidate.data = data
	after, err := a.parse(candidate)
	if err != nil || (binary == "" && after.entry != nil) || (binary != "" && !after.match) {
		return unsupported
	}
	// The child table can create/erase an implicit empty mcp_servers parent.
	// Compare every other parsed setting, without encoding the document again.
	for _, doc := range []connectObject{before.document, after.document} {
		servers, _ := connectTable(doc, "mcp_servers")
		delete(servers, "signal")
		if len(servers) == 0 {
			delete(doc, "mcp_servers")
		}
	}
	if !reflect.DeepEqual(before.document, after.document) {
		return before.file.problem("could not verify that only signal would change; edit the signal table in your editor")
	}
	return before.file.save(data)
}

func connectCodexEntry(binary string) string {
	command, _ := json.Marshal(binary) // JSON basic string escapes are valid TOML here.
	return "[mcp_servers.signal]\ncommand = " + string(command) + "\nargs = [\"mcp\"]\ndefault_tools_approval_mode = \"writes\"\n"
}

func (*connectCodex) next() (string, string) { return "Codex", "`/mcp` in Codex" }

// BurntSushi validates the whole document and each candidate table header.
// This scan is only for physical spans: it does not interpret TOML values or
// re-encode the file. Never mistake a line inside a multiline value for a header.
func stripConnectTOMLSignal(data []byte) ([]byte, bool) {
	var scan connectTOMLSpanScan
	var found, dropping bool
	out := make([]byte, 0, len(data))
	for _, line := range bytes.SplitAfter(data, []byte{'\n'}) {
		atBoundary := scan.quote == 0 && scan.depth == 0
		trimmed := bytes.TrimSpace(line)
		empty := len(trimmed) == 0 || trimmed[0] == '#'
		if atBoundary && !empty && trimmed[0] == '[' {
			var table connectObject
			md, err := toml.Decode(string(line), &table)
			keys := md.Keys()
			if err != nil || len(keys) != 1 {
				return nil, false
			}
			p := keys[0]
			dropping = len(p) >= 2 && p[0] == "mcp_servers" && p[1] == "signal"
			if dropping && len(p) == 2 {
				if found || bytes.HasPrefix(trimmed, []byte("[[")) {
					return nil, false
				}
				found = true
			}
		} else {
			scan.line(line)
		}
		if !dropping || atBoundary && empty {
			out = append(out, line...)
		}
	}
	return out, found && scan.quote == 0 && scan.depth == 0
}

type connectTOMLSpanScan struct {
	quote byte
	multi bool
	depth int
}

func (s *connectTOMLSpanScan) line(line []byte) {
	for i := 0; i < len(line); i++ {
		c := line[i]
		if s.quote != 0 {
			if c == '\\' && s.quote == '"' {
				i++
				continue
			}
			if c != s.quote {
				continue
			}
			if s.multi {
				end := i + 1
				for end < len(line) && line[end] == c {
					end++
				}
				if end-i < 3 {
					continue
				}
				i = end - 1
			}
			s.quote, s.multi = 0, false
			continue
		}
		switch c {
		case '#':
			return
		case '\'', '"':
			s.quote = c
			s.multi = i+2 < len(line) && line[i+1] == c && line[i+2] == c
			if s.multi {
				i += 2
			}
		case '[', '{':
			s.depth++
		case ']', '}':
			s.depth--
		}
	}
}
