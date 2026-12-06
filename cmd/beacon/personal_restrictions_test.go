package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/logs"
	"github.com/CrossTerra/beacon/internal/runner"
)

func confirmCollectorStems(t *testing.T, dir string, stems ...string) {
	t.Helper()
	cfg, err := config.Load(filepath.Join(dir, "config.yaml"))
	must(t, err)
	s := collectorRestrictions(cfg)
	must(t, os.MkdirAll(s.Dir, 0o700))
	for _, stem := range stems {
		must(t, s.SetConfirmed(stem, true))
	}
}

func TestPersonalBindingMissingSummary(t *testing.T) {
	var out strings.Builder
	a := &app{stdout: &out}
	a.printReport(&runner.Report{
		Send: true, Withheld: []runner.Withheld{{Source: "gmail", Prefix: "gmail:*", Reason: logs.ReasonBindingMissing, Items: 1}},
		WithheldPending: runner.PersonalWithheld{BindingMissing: 2},
	}, false, false)
	a.printRetry(&runner.RetryReport{Withheld: runner.PersonalWithheld{BindingMissing: 3}})
	const why = "Beacon could not verify the local Signal binding for personal restrictions."
	for _, want := range []string{
		"source gmail: 1 items held, not sent: " + why,
		"Pending bodies on personal subjects not sent: 2.\n  2: " + why,
		"Rejected events on personal subjects not sent: 3.\n  3: " + why,
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in\n%s", want, out.String())
		}
	}
}

func TestUpgradeHoldsPersonalItemsOnSignalRestrictionAlone(t *testing.T) {
	_, sig, dir, run := slackSetup(t, true)
	run("run", "--first", "--once")
	run("accept-first")
	// The fake only advertises the prefix; the advertisement does not grant local authority.
	sig.Restrict("slack:dm:*")
	report := run("run", "--once")
	if !strings.Contains(report, "confirm the governing restriction under slack:dm:* with your passkey in Needs you") {
		t.Fatalf("missing upgrade guidance: %s", report)
	}
	for _, req := range sig.Requests() {
		if strings.Contains(string(req.Body), `"subject":"slack:dm:`) {
			t.Fatal("Signal's claim alone released a personal request")
		}
	}
	if _, ok := sig.Event("slack:C0ENG:1794133800.000400"); !ok {
		t.Fatal("the public channel item should still send")
	}
	sent, local := legacyCollectorViews(filepath.Join(dir, "config.yaml"))
	seen, err := local.Observed()
	must(t, err)
	confirmed, err := local.Confirmed()
	must(t, err)
	if local.Dir != sent.Dir || !slices.Equal(seen, []string{"slack:dm:"}) || len(confirmed) != 0 {
		t.Fatal("review did not get the separate observation with no confirmations")
	}
}
