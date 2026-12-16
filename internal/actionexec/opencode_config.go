package actionexec

import (
	"encoding/json"
	"io/fs"
	"path/filepath"

	opencodegate "github.com/CrossTerra/beacon/integrations/opencode-gate"
	"github.com/CrossTerra/beacon/internal/approval"
)

// OpenCodeConfigDir is where Beacon writes the configuration for the OpenCode processes it starts, in
// its private state directory. The gate refuses any tool call that names Beacon's state directory, so
// an agent cannot change it.
const OpenCodeConfigDir = "opencode"

// WriteOpenCodeConfig writes the gate plugin this binary was built with and an OpenCode configuration
// that loads it and one `beacon mcp` server (DEC-112). OpenCode merges the file over the person's own
// configuration. It returns the environment to add to the process: OPENCODE_CONFIG, and BEACON_BIN and
// BEACON_STATE_DIR so the gate calls this Beacon and this state directory.
func WriteOpenCodeConfig(state, beacon string) ([]string, error) {
	dir := filepath.Join(state, OpenCodeConfigDir)
	gate := filepath.Join(dir, "gate")
	for _, d := range []string{dir, gate} {
		if err := approval.PrivateDir(d); err != nil {
			return nil, err
		}
	}
	err := fs.WalkDir(opencodegate.Files, ".", func(name string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := opencodegate.Files.ReadFile(name)
		if err != nil {
			return err
		}
		return approval.WritePrivate(filepath.Join(gate, name), b)
	})
	if err != nil {
		return nil, err
	}
	config := map[string]any{
		"plugins": []string{gate},
		"mcp": map[string]any{"servers": map[string]any{
			"signal": map[string]any{"type": "local", "command": []string{beacon, "mcp", "--state-dir", state}},
		}},
	}
	b, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "opencode.json")
	if err := approval.WritePrivate(path, append(b, '\n')); err != nil {
		return nil, err
	}
	return []string{"OPENCODE_CONFIG=" + path, "BEACON_BIN=" + beacon, "BEACON_STATE_DIR=" + state}, nil
}
