package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/coverage"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/logs"
	personalstate "github.com/CrossTerra/beacon/internal/personal"
)

type doctorCollector struct {
	Mode     string           `json:"mode"`
	Coverage []doctorCoverage `json:"coverage"`
}

type doctorCoverage struct {
	Source      string     `json:"source"`
	Status      string     `json:"status"`
	LastPass    *time.Time `json:"last_pass"`
	LastSuccess *time.Time `json:"last_success"`
	Failures    int        `json:"consecutive_failures"`
}

func (r *doctorReport) inspectCollector(dir string, managed bool, now time.Time) {
	if r.Signal.Status == "unknown" {
		return // choosing the ordinary config could misreport a damaged pairing as legacy
	}
	const fix = "Check beacon logs and ask the person or maintainer to check the collector configuration. Do not edit managed config.yaml."
	cfg, err := readDoctorCollectorConfig(dir, managed)
	if errors.Is(err, os.ErrNotExist) {
		r.Collector.Mode = "off"
		return
	}
	if err != nil {
		r.finding("collector_config_unknown", "person", fix, true)
		return
	}
	r.Collector.Mode = string(cfg.Mode)
	if cfg.Mode == config.Send {
		r.inspectPersonalRestrictions(collectorRestrictions(cfg))
	}
	if managed {
		r.inspectRulesEdit(dir, cfg)
	}
	if cfg.Mode != config.Send || len(cfg.Sources) == 0 {
		return // dry runs do not write coverage; old coverage may survive a mode change
	}
	r.Collector.Coverage, err = readDoctorCoverage(cfg, managed, now)
	if err != nil {
		r.Collector.Coverage = []doctorCoverage{}
		r.finding("coverage_unknown", "assistant", "Check beacon logs and retry doctor. If coverage is still unreadable, ask the maintainer; do not remove the record.", true)
		return
	}
	var missing, failing, limited bool
	for _, entry := range r.Collector.Coverage {
		missing = missing || entry.Status == "missing"
		failing = failing || entry.Status == coverage.StatusFailing
		limited = limited || entry.Status == coverage.StatusLimited
	}
	if missing {
		r.finding("coverage_missing", "assistant", "Wait for the first collector pass, then check beacon status --coverage and beacon logs if coverage is still missing.", false)
	}
	if failing {
		r.finding("coverage_failing", "assistant", "Check beacon status --coverage and beacon logs for the failing source; ask the person to reauthorize if needed.", false)
	}
	if limited {
		r.finding("coverage_limited", "assistant", "Check beacon status --coverage for limits or gaps. Do not treat partial coverage as complete.", false)
	}
}

func readDoctorCollectorConfig(dir string, managed bool) (*config.Config, error) {
	var path string
	var err error
	if managed {
		path = localstate.PairedCollectorPath(dir)
		_, err = approval.CheckPrivate(filepath.Dir(path), os.ModeDir|0o700)
	} else if os.Getenv("BEACON_CONFIG") != "" {
		return nil, errors.New("collector config override") // do not open a caller-selected file
	} else {
		path, err = config.DefaultPath()
	}
	var b []byte
	if err == nil {
		b, err = doctorPrivateRead(path, 1<<20)
	}
	if err == nil && managed {
		// It is safe to read the declaration, but confirming the seal would
		// open key material. Never use this result to activate a collector.
		header, body, _ := bytes.Cut(b, []byte("\n"))
		if !bytes.HasPrefix(header, []byte("# beacon-managed: ")) {
			err = localstate.ErrPairedCollector
		}
		b = body
	}
	if err != nil {
		return nil, err
	}
	cfg, err := config.Parse(b)
	if err != nil {
		return nil, err
	}
	cfg.Path = path
	return cfg, nil
}

// doctorCollectorState is the collector state directory diagnostics read.
func doctorCollectorState(cfg *config.Config, managed bool) string {
	if managed {
		// Use the canonical directory only; the unchecked config cannot redirect reads.
		return filepath.Join(filepath.Dir(cfg.Path), "collector")
	}
	return cfg.StatePath()
}

func readDoctorCoverage(cfg *config.Config, managed bool, now time.Time) ([]doctorCoverage, error) {
	var rec coverage.Record
	state, err := localstate.Dir(doctorCollectorState(cfg, managed), false)
	if err == nil {
		var f *os.File
		f, err = approval.OpenPrivate(filepath.Join(state, coverage.FileName), os.O_RDONLY)
		if err == nil {
			rec, err = coverage.Decode(f)
			f.Close()
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	now = now.UTC()
	rows := make([]doctorCoverage, 0, len(cfg.Sources))
	for _, src := range cfg.Sources {
		entry := doctorCoverage{Source: src.SourceName(), Status: "missing"}
		if c := rec.Sources[entry.Source]; c != nil {
			entry.Status, entry.LastPass, entry.LastSuccess, entry.Failures = c.Status(now), &c.LastPass, c.LastSuccess, c.Failures
		}
		rows = append(rows, entry)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Source < rows[j].Source })
	return rows, nil
}

func (r *doctorReport) inspectPersonalRestrictions(store personalstate.Store) {
	waiting, code := waitingPersonalRestrictions(store)
	switch code {
	case string(logs.ReasonBindingMissing):
		r.finding(code, "person", personalBindingMissingText+" Personal collector sends stay local. Ask the maintainer to check the collector configuration and pairing.", true)
	case "personal_confirmations_unknown":
		r.finding(code, "person", "Beacon could not read or validate personal-confirmations.json. Personal collector sends stay local. Ask the maintainer to check the file; do not edit or delete it as a test.", true)
	case "personal_restrictions_unknown":
		r.finding(code, "person", "Beacon could not read or validate the collector's personal restriction snapshot. Check beacon logs and retry after the next collector pass.", true)
	}
	if len(waiting) > 0 {
		r.Notices = append(r.Notices, "Personal restrictions awaiting local confirmation (last collector report): "+strings.Join(waiting, ", ")+". Personal collector bodies stay local until you confirm each restriction once with your passkey in Needs you. Beacon never imports confirmations from Signal.")
	}
}

func waitingPersonalRestrictions(store personalstate.Store) ([]string, string) {
	if !store.Configured() {
		return nil, string(logs.ReasonBindingMissing)
	}
	confirmed, err := store.Confirmed()
	if errors.Is(err, os.ErrNotExist) {
		return nil, "" // no collector state yet
	}
	if err != nil {
		return nil, "personal_confirmations_unknown"
	}
	observed, err := store.Observed()
	if err != nil {
		return nil, "personal_restrictions_unknown"
	}
	var waiting []string
	for _, stem := range observed {
		if !slices.Contains(confirmed, stem) {
			waiting = append(waiting, stem+"*")
		}
	}
	return waiting, ""
}

// inspectRulesEdit reports edited rules the collector does not use yet. The config is not seal-checked here, so this
// is a hint for the person, never a decision about what the collector runs.
func (r *doctorReport) inspectRulesEdit(dir string, cfg *config.Config) {
	pending, err := localstate.PairedEditPending(dir, cfg, func() ([]byte, error) { return doctorPrivateRead(cfg.RulesPath(), 1<<20) })
	if err != nil {
		r.finding("rules_edit_unknown", "person", "Check that the edited rules files are yours with mode 600, then run beacon rules apply, or beacon rules edit --reset to start again.", true)
	} else if pending {
		r.finding("rules_not_applied", "person", "Run beacon rules apply to review and apply the edited rules, or beacon rules edit --reset to discard them.", false)
	}
}
