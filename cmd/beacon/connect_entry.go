package main

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
)

// Match the wire format used by Signal (internal/vault/signal_pair.go), also
// inside a Bearer header or URL. Only the public ID capture can leave this code.
var connectKeyPattern = regexp.MustCompile(`sig_([0-9a-hjkmnp-tv-z]{26})_[A-Za-z0-9_-]{43}`)
var connectNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,127}$`)
var connectProgramPattern = regexp.MustCompile(`^[\pL\pN_./~+-]{1,512}$`)
var connectHostPattern = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)

func connectKeyIDs(value any) []string {
	ids := map[string]bool{}
	var visit func(any)
	visit = func(value any) {
		switch x := value.(type) {
		case string:
			for _, m := range connectKeyPattern.FindAllStringSubmatch(x, -1) {
				ids["key_"+m[1]] = true
			}
			if decoded, err := url.PathUnescape(x); err == nil && decoded != x {
				for _, m := range connectKeyPattern.FindAllStringSubmatch(decoded, -1) {
					ids["key_"+m[1]] = true
				}
			}
		case []any:
			for _, v := range x {
				visit(v)
			}
		case []string:
			for _, v := range x {
				visit(v)
			}
		case map[string]any:
			for _, v := range x {
				visit(v)
			}
		case []map[string]any: // TOML arrays of tables
			for _, v := range x {
				visit(v)
			}
		}
	}
	visit(value)
	var out []string
	for id := range ids {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// Only emit fixed classifications and allowlisted metadata. Never format an
// entry, a parser/URL error, a raw URL, or a value from args, env or headers.
func summarizeConnectEntry(entry connectObject) string {
	var fields []string
	if raw, ok := entry["url"].(string); ok || entry["type"] == "remote" || entry["type"] == "http" || entry["type"] == "sse" {
		fields = append(fields, "remote")
		if u, err := url.Parse(raw); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
			if host := u.Hostname(); !connectLooksSecret(host) && (connectHostPattern.MatchString(host) || net.ParseIP(host) != nil) {
				fields = append(fields, "scheme "+u.Scheme, fmt.Sprintf("host %q", host))
			}
		}
	} else {
		fields = append(fields, "local")
		program, _ := entry["command"].(string)
		args, _ := connectStrings(entry["args"])
		if cmd, ok := connectStrings(entry["command"]); ok && len(cmd) > 0 {
			program, args = cmd[0], cmd[1:]
		}
		if displayableConnectProgram(program) {
			fields = append(fields, fmt.Sprintf("program %q", program))
		} else {
			fields = append(fields, "a command Beacon will not display")
		}
		fields = append(fields, fmt.Sprintf("%d argument(s)", len(args)))
	}
	for _, group := range []struct {
		label string
		keys  []string
	}{
		{"environment names", []string{"env", "environment", "env_vars", "bearer_token_env_var"}},
		{"header names", []string{"headers", "http_headers", "env_http_headers"}},
	} {
		var names []string
		for _, key := range group.keys {
			var candidates []string
			if m, ok := entry[key].(map[string]any); ok {
				for name := range m {
					candidates = append(candidates, name)
				}
			} else if key == "env_vars" {
				candidates, _ = connectStrings(entry[key])
			} else if key == "bearer_token_env_var" {
				if name, ok := entry[key].(string); ok {
					candidates = append(candidates, name)
				}
			}
			for _, name := range candidates {
				if connectNamePattern.MatchString(name) && !connectLooksSecret(name) {
					names = append(names, name)
				}
			}
		}
		if len(names) > 0 {
			slices.Sort(names)
			fields = append(fields, group.label+" "+strings.Join(slices.Compact(names), ", "))
		}
	}
	if ids := connectKeyIDs(entry); len(ids) > 0 {
		fields = append(fields, "holds a Signal key in plain text: "+strings.Join(ids, ", "))
	}
	return strings.Join(fields, "; ")
}

func displayableConnectProgram(program string) bool {
	if !connectProgramPattern.MatchString(program) || connectLooksSecret(program) {
		return false
	}
	info, err := os.Stat(program)
	return err == nil && info.Mode().IsRegular()
}

func connectLooksSecret(s string) bool {
	return strings.Contains(strings.ToLower(s), "sig_")
}

func connectLocalArgs(entry connectObject, binary string) bool {
	args, ok := connectStrings(entry["args"])
	return ok && slices.Equal(args, []string{"mcp"}) && entry["command"] == binary
}
