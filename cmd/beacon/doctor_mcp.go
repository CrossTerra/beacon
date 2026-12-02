package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/CrossTerra/beacon/internal/approval"
)

// Configs can contain plaintext tokens. Only connect, which already has to
// inspect the entry, reads them. Doctor compares metadata with its receipt.
func mcpFingerprint(path string, info os.FileInfo) string {
	st := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%x\n", sha256.Sum256(fmt.Appendf(nil, "%q %d %d %d %d %s", path,
		st.Dev, st.Ino, info.Mode(), info.Size(), info.ModTime().UTC())))
}

func mcpReceiptDir(binary string) string {
	return filepath.Join(filepath.Dir(binary), ".beacon-mcp")
}

// Only track apps whose registrations Beacon edits directly. Native app
// commands and ordinary app bookkeeping can rewrite a config independently
// of its MCP entry, so those apps do not get metadata-based checks.
func tracksMCPRegistration(name string) bool {
	return name == "codex" || name == connectClaudeDesktopTarget
}

func rememberMCPRegistration(binary, name string, file connectFile) {
	if !tracksMCPRegistration(name) {
		return
	}
	dir := mcpReceiptDir(binary)
	if file.info != nil && approval.PrivateDir(dir) == nil {
		// Best effort: failure to record diagnostic evidence is not a failed edit.
		_ = approval.WritePrivate(filepath.Join(dir, name), []byte(mcpFingerprint(file.path, file.info)))
	}
}

func forgetMCPRegistration(binary, name string) {
	if !tracksMCPRegistration(name) {
		return
	}
	dir := mcpReceiptDir(binary)
	if _, err := approval.CheckPrivate(dir, os.ModeDir|0o700); err == nil {
		_ = os.Remove(filepath.Join(dir, name))
	}
}

type doctorApp struct {
	App          string `json:"app"`
	Registration string `json:"registration"`
}

func mcpConfigPath(home, name string) (string, error) {
	switch name {
	case "codex":
		dir, err := connectConfigDir(home, "CODEX_HOME", ".codex")
		return filepath.Join(dir, "config.toml"), err
	default:
		return filepath.Join(home, "Library/Application Support/Claude/claude_desktop_config.json"), nil
	}
}

func (r *doctorReport) inspectMCP(home, binary, platform string) {
	names := []string{"opencode", "claude", "codex"}
	if platform == "darwin" {
		names = append(names, connectClaudeDesktopTarget)
	}
	dir := mcpReceiptDir(binary)
	_, dirErr := approval.CheckPrivate(dir, os.ModeDir|0o700)
	if dirErr != nil && !os.IsNotExist(dirErr) {
		r.finding("mcp_receipt_directory_unreadable", "person", "Ask the Beacon maintainer to check ~/.local/bin/.beacon-mcp. It must be an accessible directory owned by your login user, with mode 0700, not a symlink. Do not let the assistant edit it.", true)
	}
	for _, name := range names {
		state := "not_recorded"
		if !tracksMCPRegistration(name) {
			state = "not_checked"
		} else if dirErr == nil {
			state = r.inspectMCPApp(home, dir, name)
		} else if !os.IsNotExist(dirErr) {
			state = "unknown"
		}
		r.MCPApps = append(r.MCPApps, doctorApp{name, state})
	}
}

func (r *doctorReport) inspectMCPApp(home, dir, name string) string {
	b, err := doctorPrivateRead(filepath.Join(dir, name), 65)
	if os.IsNotExist(err) {
		return "not_recorded"
	}
	if err != nil {
		r.finding("mcp_receipt_unreadable", "person", fmt.Sprintf("Ask the Beacon maintainer to check the %s diagnostic receipt in ~/.local/bin/.beacon-mcp. Restore a readable, single-link regular receipt owned by your login user with mode 0600, or have the maintainer set aside the invalid receipt. Do not let the assistant edit it.", name), true)
		return "unknown"
	}
	path, err := mcpConfigPath(home, name)
	if err != nil {
		r.finding("mcp_codex_home_invalid", "assistant", "Set CODEX_HOME to the actual Codex configuration directory as an absolute path without control characters, or unset it if Codex uses ~/.codex. Then rerun doctor in that environment.", true)
		return "unknown"
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "not_recorded"
	}
	if err != nil || !info.Mode().IsRegular() {
		r.finding("mcp_config_path_unusable", "person", fmt.Sprintf("Check the %s config path with the app maintainer. Restore access to a regular config file at the expected location; do not follow a symlink or let the assistant edit the config.", name), true)
		return "unknown"
	}
	if string(b) == mcpFingerprint(path, info) {
		return "recorded"
	}
	return "changed"
}
