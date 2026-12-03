package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/CrossTerra/beacon/internal/actionexec"
)

func (r *doctorReport) inspectOpenCode(ctx context.Context, home, dir string) {
	var path string
	var explicit bool
	var checkErr error
	if dir != "" {
		runs, settingsErr := actionexec.LoadRunSettings(dir)
		if settingsErr != nil && runs == nil {
			r.finding("opencode_settings_unknown", "person", "Check the private agent-runs.json and default OpenCode path. "+openCodeRetry, true)
			return
		}
		if runs != nil {
			path, checkErr, explicit = runs.Opencode, settingsErr, runs.OpenCodeExplicit
		}
	}
	if path == "" && checkErr == nil {
		path, checkErr = actionexec.DefaultOpenCode(home)
	}
	fix := openCodeRetry
	if explicit {
		fix += " The installer keeps your explicit opencode path; fix it or omit that field from agent-runs.json with the service stopped to use the installer's selection."
	}
	var v actionexec.OpenCodeProbe
	if checkErr == nil {
		v, checkErr = actionexec.ProbeOpenCode(ctx, path)
	}
	switch {
	case errors.Is(checkErr, actionexec.ErrOpenCodeRecordInvalid):
		r.finding("opencode_record_invalid", "person", "The installer's OpenCode path record is invalid or unreadable. "+openCodeRetry+" If the installer cannot replace the record, set aside ~/.local/bin/.beacon-opencode-path and rerun it.", true)
	case errors.Is(checkErr, actionexec.ErrOpenCodeLink):
		r.finding("opencode_path_unusable", "person", "Beacon's default OpenCode path contains a symbolic link. "+openCodeRetry+" Or set opencode explicitly in agent-runs.json with the service stopped.", false)
	case errors.Is(checkErr, actionexec.ErrOpenCodeUnsafe):
		r.finding("opencode_unsafe", "person", actionexec.ErrOpenCodeUnsafe.Error()+". "+fix, false)
	case errors.Is(checkErr, actionexec.ErrOpenCodeMissing) && explicit:
		r.finding("opencode_path_unusable", "person", "No executable OpenCode at the configured agent-run path. "+fix, false)
	case errors.Is(checkErr, actionexec.ErrOpenCodeMissing):
		r.finding("opencode_missing", "person", "No executable OpenCode at Beacon's default path. "+fix, false)
	case checkErr != nil:
		r.finding("opencode_version_unknown", "person", "OpenCode did not report a recognizable version. "+fix, true)
	case v.Order < 0:
		r.finding("opencode_unsupported", "person", fmt.Sprintf("OpenCode %s is older than %s. %s", v.Version, actionexec.OpenCodeVersion, fix), false)
	}
}
