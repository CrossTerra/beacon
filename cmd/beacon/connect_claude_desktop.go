package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
)

type connectClaudeDesktop struct{ home, binary, path string }

func (a *connectClaudeDesktop) locate(_ context.Context) error {
	a.path = filepath.Join(a.home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
	return nil
}

func (a *connectClaudeDesktop) read() (connectState, error) {
	f, err := readConnectFile(a.path)
	if err != nil {
		return connectState{}, err
	}
	return a.parse(f)
}

func (a *connectClaudeDesktop) parse(f connectFile) (connectState, error) {
	s := connectState{file: f}
	doc, locations, err := parseConnectJSON(f, false)
	if err != nil {
		return s, err
	}
	servers, okServers := connectTable(doc, "mcpServers")
	entry, okEntry := connectTable(servers, "signal")
	if !okServers || !okEntry {
		return s, f.problem("unsupported Claude Desktop MCP layout; inspect mcpServers in your editor and retry")
	}
	s.document, s.entry = doc, entry
	s.insertAt = locations.mcpServersEnd
	if servers == nil {
		s.insertAt = locations.rootEnd
	}
	s.match = len(entry) == 2 && connectLocalArgs(entry, a.binary)
	return s, nil
}

func (a *connectClaudeDesktop) add(_ context.Context, before connectState, binary string) error {
	entry := connectClaudeDesktopEntry(binary)
	var data []byte
	if before.file.info == nil {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, []byte(`{"mcpServers":{`+entry+`}}`), "", "  "); err != nil {
			return before.file.problem("could not build the Claude Desktop MCP entry")
		}
		data = append(pretty.Bytes(), '\n')
	} else {
		// Insert after the last member (or the opening brace) without
		// serializing unrelated keys, whitespace, or number/string literals.
		servers, _ := connectTable(before.document, "mcpServers")
		members := len(servers)
		if servers == nil {
			members = len(before.document)
			entry = `"mcpServers":{` + entry + `}`
		}
		if members != 0 {
			entry = ", " + entry
		}
		data = make([]byte, 0, len(before.file.data)+len(entry))
		data = append(data, before.file.data[:before.insertAt]...)
		data = append(data, entry...)
		data = append(data, before.file.data[before.insertAt:]...)
	}
	if len(data) > connectFileLimit {
		return before.file.problem("the config would exceed Beacon's size limit; add the signal entry in your editor")
	}
	candidate := before.file
	candidate.data = data
	after, err := a.parse(candidate)
	if err != nil || !after.match {
		return before.file.problem("could not verify the signal entry; add it in your editor")
	}
	servers, _ := connectTable(after.document, "mcpServers")
	delete(servers, "signal")
	if _, existed := before.document["mcpServers"]; !existed {
		delete(after.document, "mcpServers")
	}
	if !reflect.DeepEqual(before.document, after.document) {
		return before.file.problem("could not verify that only signal would change; add it in your editor")
	}
	return before.file.save(data)
}

func connectClaudeDesktopEntry(binary string) string {
	command, _ := json.Marshal(binary)
	return `"signal":{"command":` + string(command) + `,"args":["mcp"]}`
}

func (*connectClaudeDesktop) next() (string, string) { return "Claude Desktop", "" }
