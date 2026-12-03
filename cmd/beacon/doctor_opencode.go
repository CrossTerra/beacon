package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/CrossTerra/beacon/internal/actionexec"
)

const openCodeSetup = "Install or update OpenCode yourself: curl -fsSL https://opencode.ai/v2/install | bash (or brew install anomalyco/tap/opencode-v2). Open OpenCode and run /connect to sign in to your model provider."
const openCodeDoctorPATH = "For OpenCode discovery, doctor searches your terminal's PATH, which may differ from the service's."

func (a *app) cmdCheckOpenCode(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return errors.New("usage: beacon check-opencode")
	}
	home, _ := os.UserHomeDir()
	if _, problem := checkOpenCode(ctx, nil, home, os.Getenv("PATH")); problem != "" {
		_, err := fmt.Fprintf(a.stderr, "Warning: %s Beacon will still install. %s\n", problem, openCodeSetup)
		return err
	}
	return nil
}

func (r *doctorReport) inspectOpenCode(ctx context.Context, home, dir string) {
	var runs *actionexec.RunSettings
	if dir != "" {
		var err error
		runs, err = actionexec.ReadRunSettings(dir)
		if err != nil {
			r.finding("opencode_settings_unknown", "person", "Check the private agent-runs.json. The optional opencode setting must be an absolute executable path.", true)
			return
		}
	}
	code, problem := checkOpenCode(ctx, runs, home, os.Getenv("PATH"))
	if code == "" {
		return
	}
	fix := problem + " " + openCodeSetup
	if code == "opencode_unsafe" {
		fix += " Use a trusted installation location; do not bypass the permission checks."
	}
	if runs != nil && runs.OpenCodeExplicit {
		fix += " With the service stopped, point opencode in agent-runs.json at the trusted executable or omit it to use discovery."
	} else {
		fix += " " + openCodeDoctorPATH
	}
	r.finding(code, "person", fix, code == "opencode_version_unknown")
}

func checkOpenCode(ctx context.Context, runs *actionexec.RunSettings, home, pathEnv string) (code, problem string) {
	path, err := actionexec.ResolveRunOpenCode(runs, home, pathEnv)
	var version actionexec.OpenCodeProbe
	if err == nil {
		version, err = actionexec.ProbeOpenCode(ctx, path)
	}
	switch {
	case errors.Is(err, actionexec.ErrOpenCodeUnsafe):
		return "opencode_unsafe", "OpenCode path refused: " + err.Error() + "."
	case errors.Is(err, actionexec.ErrOpenCodeMissing):
		if runs != nil && runs.OpenCodeExplicit {
			return "opencode_missing", "No executable OpenCode at the configured agent-run path."
		}
		return "opencode_missing", "OpenCode was not found on PATH or in its standard install locations."
	case err != nil:
		return "opencode_version_unknown", "OpenCode did not report a recognizable version."
	case version.Order < 0:
		return "opencode_unsupported", fmt.Sprintf("OpenCode %s is older than the supported minimum (%s).", version.Version, actionexec.OpenCodeVersion)
	}
	return "", ""
}
