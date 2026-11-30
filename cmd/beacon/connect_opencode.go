package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
)

type connectOpenCode struct{ home, binary, cli, dir string }

var connectOpenCodeVersion = regexp.MustCompile(`^(?:opencode v?)?([0-9]+)\.[0-9]+\.[0-9]+(?:[-+][a-zA-Z0-9.+-]+)?\s*$`)

func (a *connectOpenCode) locate(ctx context.Context) error {
	a.cli = findConnectCLI(a.home, "opencode")
	if a.cli == "" {
		return errors.New("OpenCode CLI not found; install OpenCode 2 or later, put `opencode` on PATH, then retry")
	}
	config, err := connectConfigDir(a.home, "XDG_CONFIG_HOME", ".config")
	if err != nil {
		return err
	}
	a.dir = filepath.Join(config, "opencode")
	v, err := runConnectCLI(ctx, a.home, a.cli, "--version")
	if err != nil {
		return err
	}
	m := connectOpenCodeVersion.FindSubmatch(v)
	if m == nil {
		return errors.New("could not verify the OpenCode version; install OpenCode 2 or later and retry")
	}
	if major, err := strconv.Atoi(string(m[1])); err != nil || major < 2 {
		return errors.New("OpenCode 2 or later is required; update OpenCode and retry")
	}
	return nil
}

func (a *connectOpenCode) read() (connectState, error) {
	plain, err := readConnectFile(filepath.Join(a.dir, "opencode.json"))
	if err != nil {
		return connectState{}, err
	}
	commented, err := readConnectFile(filepath.Join(a.dir, "opencode.jsonc"))
	if err != nil {
		return connectState{}, err
	}
	if plain.info != nil && commented.info != nil {
		return connectState{}, fmt.Errorf("both %q and %q exist; consolidate your OpenCode user config into one of these files and retry", plain.path, commented.path)
	}
	if commented.info != nil {
		return a.parse(commented)
	}
	return a.parse(plain)
}

func (a *connectOpenCode) parse(file connectFile) (connectState, error) {
	s := connectState{file: file}
	doc, spans, err := parseConnectJSON(file, filepath.Ext(file.path) == ".jsonc")
	if err != nil {
		return s, err
	}
	s.document = doc
	mcp, okMCP := connectTable(doc, "mcp")
	servers, okServers := connectTable(mcp, "servers")
	entry, okEntry := connectTable(servers, "signal")
	legacy, okLegacy := connectTable(mcp, "signal")
	if !okMCP || !okServers || !okEntry || !okLegacy || entry != nil && legacy != nil {
		return s, file.problem("ambiguous or unsupported OpenCode MCP layout; inspect both MCP layouts in this file and retry")
	}
	legacyOthers := connectWithoutSignal(mcp)
	delete(legacyOthers, "servers")
	s.others = [2]connectObject{connectWithoutSignal(servers), legacyOthers}
	s.entry, s.span = entry, spans[false]
	if legacy != nil {
		s.entry, s.span, s.legacy = legacy, spans[true], true
	}
	// An obsolete layout is not treated as an installed V2 entry. Require
	// replacement even if its command happens to match.
	command, ok := connectStrings(s.entry["command"])
	s.match = !s.legacy && len(s.entry) == 2 && s.entry["type"] == "local" && ok && slices.Equal(command, []string{a.binary, "mcp"})
	return s, nil
}

func (a *connectOpenCode) add(ctx context.Context, before connectState, binary string) error {
	if before.entry != nil {
		if err := a.remove(ctx, before); err != nil {
			return err
		}
		newState, err := a.read()
		if err != nil {
			return err
		}
		if newState.entry != nil || newState.file.path != before.file.path || !reflect.DeepEqual(before.others, newState.others) {
			return before.file.problem("MCP entries changed after removing signal; review them in OpenCode and retry")
		}
		before = newState
	}
	args := []string{"mcp", "add", "signal", "--global", "--", binary, "mcp"}
	return connectAppEdit(ctx, a, before, a.home, a.cli, false, args)
}

func (a *connectOpenCode) remove(_ context.Context, before connectState) error {
	now, err := a.read()
	if err != nil {
		return err
	}
	if err := before.file.unchanged(now.file); err != nil {
		return err
	}
	if before.span.end <= before.span.start {
		return before.file.problem("could not locate the whole signal entry; remove it in your editor")
	}
	data := before.span.remove(before.file.data)
	candidate := before.file
	candidate.data = data
	after, err := a.parse(candidate)
	mcp, _ := connectTable(before.document, "mcp")
	target := mcp
	if !before.legacy {
		target, _ = connectTable(mcp, "servers")
	}
	delete(target, "signal")
	if err != nil || after.entry != nil || !reflect.DeepEqual(before.document, after.document) {
		return before.file.problem("could not verify that only signal would change; remove it in your editor")
	}
	return before.file.save(data)
}

func (*connectOpenCode) next() (string, string) { return "OpenCode", "`/mcps` in OpenCode" }
