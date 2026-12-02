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

func rememberMCPRegistration(binary, name string, file connectFile) {
	dir := mcpReceiptDir(binary)
	if file.info != nil && approval.PrivateDir(dir) == nil {
		// Best effort: failure to record diagnostic evidence is not a failed edit.
		_ = approval.WritePrivate(filepath.Join(dir, name), []byte(mcpFingerprint(file.path, file.info)))
	}
}

func forgetMCPRegistration(binary, name string) {
	dir := mcpReceiptDir(binary)
	if _, err := approval.CheckPrivate(dir, os.ModeDir|0o700); err == nil {
		_ = os.Remove(filepath.Join(dir, name))
	}
}

type doctorApp struct {
	App          string `json:"app"`
	Registration string `json:"registration"`
}

func mcpConfigPaths(home, name string) ([]string, error) {
	var env, fallback, file string
	switch name {
	case "opencode":
		env, fallback = "XDG_CONFIG_HOME", ".config"
	case "claude":
		env, fallback, file = "CLAUDE_CONFIG_DIR", ".", ".claude.json"
	case "codex":
		env, fallback, file = "CODEX_HOME", ".codex", "config.toml"
	default:
		return []string{filepath.Join(home, "Library/Application Support/Claude/claude_desktop_config.json")}, nil
	}
	dir, err := connectConfigDir(home, env, fallback)
	if err != nil {
		return nil, err
	}
	if name == "opencode" {
		return []string{filepath.Join(dir, "opencode/opencode.json"), filepath.Join(dir, "opencode/opencode.jsonc")}, nil
	}
	return []string{filepath.Join(dir, file)}, nil
}

func doctorMCP(home, binary, platform string) ([]doctorApp, bool) {
	names := []string{"opencode", "claude", "codex"}
	if platform == "darwin" {
		names = append(names, connectClaudeDesktopTarget)
	}
	dir := mcpReceiptDir(binary)
	_, dirErr := approval.CheckPrivate(dir, os.ModeDir|0o700)
	apps := make([]doctorApp, 0, len(names))
	uncertain := false
	for _, name := range names {
		state := "not_recorded"
		if dirErr == nil {
			state = doctorMCPApp(home, dir, name)
		} else if !os.IsNotExist(dirErr) {
			state = "unknown"
		}
		uncertain = uncertain || state == "unknown"
		apps = append(apps, doctorApp{name, state})
	}
	return apps, uncertain
}

func doctorMCPApp(home, dir, name string) string {
	b, err := doctorPrivateRead(filepath.Join(dir, name), 65)
	if os.IsNotExist(err) {
		return "not_recorded"
	}
	if err != nil {
		return "unknown"
	}
	paths, err := mcpConfigPaths(home, name)
	if err != nil {
		return "unknown"
	}
	count, matching := 0, false
	for _, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return "unknown"
		}
		count++
		matching = matching || string(b) == mcpFingerprint(path, info)
	}
	if count == 0 {
		return "not_recorded"
	}
	if count == 1 && matching {
		return "recorded"
	}
	return "unknown"
}
