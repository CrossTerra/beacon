package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/coverage"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/service"
)

const (
	sessionHealthBudget = 780
	sessionHeldBudget   = 480
	sessionStaleAfter   = 30 * time.Minute // age of each source's last successful collect
)

// Called only after the scoped action-types probe confirms a personal session.
// That response proves this instance is answering, even if manually started.
// Like Doctor, read only nonsecret state; do not verify the collector seal or
// invoke the full diagnostic command, which has unrelated probes.
func sessionBeaconHealth(ctx context.Context, dir string, binding playbookBinding, now time.Time) approval.Object {
	out := approval.Object{"service_running": true, "stale": nil, "behind": nil}
	unavailable := func(reason string) approval.Object {
		out["status"], out["reason"] = "unavailable", reason
		return out
	}
	settings, err := actionexec.LoadSettings(dir)
	if err != nil {
		return unavailable("state_error")
	}
	s := settings.Signal
	if s == nil {
		return unavailable("not_paired")
	}
	if binding.Origin != "" && (binding.Origin != s.Origin || binding.Person != s.Person) {
		return unavailable("binding_mismatch")
	}
	paired := pairingAtStartup(ctx, dir, s)
	if paired == nil {
		return unavailable("socket_error")
	}
	if !*paired {
		return unavailable("not_paired")
	}
	out["handle"] = "@" + s.Handle
	if sessionSize(s.Origin) <= 280 {
		out["origin"] = s.Origin
	} else {
		out["origin_truncated"] = true // never report a clipped origin as a usable URL
	}
	cfg, err := readDoctorCollectorConfig(dir, s.Paired())
	if errors.Is(err, os.ErrNotExist) {
		out["collector_mode"] = "off"
		return out
	}
	if err != nil {
		return unavailable("state_error")
	}
	origin, err := config.SignalURL(cfg.Signal.URL)
	if err != nil || origin.String() != s.Origin || strings.TrimPrefix(cfg.Person.Handle, "@") != s.Handle {
		return unavailable("binding_mismatch")
	}
	out["collector_mode"] = string(cfg.Mode)
	// The hold queue outlives sources and send mode, and its count does not depend on coverage.
	out["held"] = sessionHeld(doctorCollectorState(cfg, s.Paired()))
	if cfg.Mode != config.Send || len(cfg.Sources) == 0 {
		return out
	}
	waiting, restrictionsErr := waitingPersonalRestrictions(collectorRestrictions(cfg))
	if restrictionsErr == "" {
		out["personal_confirmations_waiting"] = len(waiting)
	}
	rows, err := readDoctorCoverage(cfg, s.Paired(), now)
	if err != nil {
		return unavailable("coverage_unknown")
	}
	return projectBeaconCoverage(out, rows, now, restrictionsErr != "")
}

// sessionHeld is the hold queue's size from the collector's last pass record:
// counts by source and fixed reason code, never keys, rules or content.
func sessionHeld(state string) approval.Object {
	dir, err := localstate.Dir(state, false)
	var pass service.Pass
	if err == nil {
		pass, err = readPrivatePass(dir)
	}
	switch {
	case errors.Is(err, os.ErrNotExist) || err == nil && pass.Held == nil:
		return nowUnavailable("not_counted")
	case err != nil:
		return nowUnavailable("state_error")
	}
	out := approval.Object{"items": pass.Held.Items}
	rows := make([]approval.Object, 0, len(pass.Held.By))
	for _, c := range pass.Held.By {
		rows = append(rows, approval.Object{"source": c.Source, "reason": c.Reason, "items": c.Items})
	}
	// The total is set first, so clipped rows cannot make the count look smaller.
	sessionPutList(out, "by", rows, sessionHeldBudget, pass.Held.Incomplete)
	return out
}

// readPrivatePass reads the collector's pass record only from a private regular file: no FIFO, symlink or
// shared file, so a diagnostic read cannot block or follow a link.
func readPrivatePass(dir string) (service.Pass, error) {
	f, err := approval.OpenPrivate(filepath.Join(dir, service.PassName), os.O_RDONLY)
	if err != nil {
		return service.Pass{}, err
	}
	defer f.Close()
	return service.DecodePass(f)
}

func projectBeaconCoverage(out approval.Object, rows []doctorCoverage, now time.Time, restrictionsUnknown bool) approval.Object {
	var since time.Time
	var behind, missing bool
	sources := make([]approval.Object, 0, len(rows))
	for _, entry := range rows {
		row := approval.Object{"source": entry.Source, "status": entry.Status, "last_success": nil}
		if at := entry.LastSuccess; at != nil && !at.IsZero() && !at.After(now) {
			row["last_success"] = at.UTC().Format(time.RFC3339)
			if crossed := at.Add(sessionStaleAfter); !now.Before(crossed) && (since.IsZero() || crossed.Before(since)) {
				since = crossed
			}
		} else {
			missing = true
		}
		behind = behind || entry.Status == coverage.StatusFailing || entry.Status == coverage.StatusLimited
		sources = append(sources, row)
	}
	out["stale"], out["behind"] = nil, nil
	if !since.IsZero() {
		out["stale"] = true
		out["since"] = since.UTC().Format(time.RFC3339)
	} else if !missing {
		out["stale"] = false
	}
	if behind || !since.IsZero() || !missing {
		out["behind"] = behind || !since.IsZero()
	}
	if missing {
		out["status"], out["reason"] = "unavailable", "coverage_unknown"
	} else if restrictionsUnknown {
		out["status"], out["reason"] = "unavailable", "state_error"
	}
	// Compute aggregate facts before clipping rows so a hidden source cannot
	// make the visible summary appear current or complete.
	sessionPutList(out, "sources", sources, sessionHealthBudget, false)
	return out
}
