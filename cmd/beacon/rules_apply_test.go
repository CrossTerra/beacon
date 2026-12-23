package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/seal"
)

const (
	appliedSendRules = "rules:\n  - {name: all, match: {}, tier: send}\n"
	narrowerRules    = "rules:\n  - {name: all, match: {}, tier: hold}\n"
)

// rulesApplyFixture is an accepted paired collector with one send rule and a one-label private list.
func rulesApplyFixture(t *testing.T) (string, localstate.SignalPreparation, *config.Config) {
	t.Helper()
	dir, prep, c := pairedRulesFixture(t)
	c.Seal.Owner = seal.OwnerList{Labels: []string{"HR"}}
	writeRulesFixture(t, dir, prep, c, appliedSendRules)
	return dir, prep, c
}

// rulesCLI runs beacon in an interactive terminal, typing input.
func rulesCLI(t *testing.T, input io.Reader, args ...string) (int, string) {
	t.Helper()
	a, out, stderr := previewCLI()
	a.stdin = input
	a.pairTerminal = func() bool { return true }
	code := a.main(t.Context(), args)
	return code, out.String() + stderr.String()
}

func appliedPolicy(t *testing.T, dir string, prep localstate.SignalPreparation) (string, seal.OwnerList) {
	t.Helper()
	c, body, err := localstate.LoadPairedCollector(dir, prep)
	must(t, err)
	return string(body), c.Seal.Owner
}

func writeEdit(t *testing.T, dir, rules, private string) {
	t.Helper()
	rulesPath, privatePath := localstate.PairedEditPaths(dir)
	must(t, approval.PrivateDir(filepath.Dir(rulesPath)))
	must(t, approval.WritePrivate(rulesPath, []byte(rules)))
	must(t, approval.WritePrivate(privatePath, []byte(private)))
}

func TestRulesEditCopiesAppliedPolicy(t *testing.T) {
	dir, _, _ := rulesApplyFixture(t)
	if code, out := rulesCLI(t, strings.NewReader(""), "rules", "apply", "--state-dir", dir); code != 1 || !strings.Contains(out, "run beacon rules edit first") {
		t.Fatalf("apply without an edit: %d %s", code, out)
	}
	if code, out := rulesCLI(t, strings.NewReader(""), "rules", "edit", "--state-dir", dir); code != 0 || !strings.Contains(out, "Copied the applied rules") {
		t.Fatalf("edit: %d %s", code, out)
	}
	edit, err := localstate.ReadPairedEdit(dir)
	must(t, err)
	if string(edit.Rules) != appliedSendRules || !slicesEqual(edit.Private.Labels, []string{"HR"}) {
		t.Fatalf("edit copied %q %+v", edit.Rules, edit.Private)
	}
	if code, out := rulesCLI(t, strings.NewReader(""), "rules", "apply", "--state-dir", dir); code != 0 || !strings.Contains(out, "already applied") {
		t.Fatalf("an unchanged edit: %d %s", code, out)
	}
	// A second edit keeps the person's changes unless they reset.
	writeEdit(t, dir, narrowerRules, "labels: [HR]\n")
	rulesCLI(t, strings.NewReader(""), "rules", "edit", "--state-dir", dir)
	if edit, _ := localstate.ReadPairedEdit(dir); string(edit.Rules) != narrowerRules {
		t.Fatal("rules edit replaced the person's edit")
	}
	rulesCLI(t, strings.NewReader(""), "rules", "edit", "--reset", "--state-dir", dir)
	if edit, _ := localstate.ReadPairedEdit(dir); string(edit.Rules) != appliedSendRules {
		t.Fatal("rules edit --reset kept the edit")
	}
}

// A change published while beacon rules edit waits for the setup lock is the one it copies.
func TestRulesEditCopiesThePolicyAppliedUnderTheLock(t *testing.T) {
	dir, _, _ := rulesApplyFixture(t)
	a, out, stderr := previewCLI()
	a.stdin = strings.NewReader("")
	a.beforeRulesEditLock = func() {
		writeEdit(t, dir, narrowerRules, "labels: [HR]\n")
		if code, out := rulesCLI(t, strings.NewReader("y\n"), "rules", "apply", "--state-dir", dir); code != 0 {
			t.Fatalf("apply: %d %s", code, out)
		}
	}
	if code := a.main(t.Context(), []string{"rules", "edit", "--reset", "--state-dir", dir}); code != 0 {
		t.Fatalf("edit: %d %s %s", code, out, stderr)
	}
	edit, err := localstate.ReadPairedEdit(dir)
	must(t, err)
	if string(edit.Rules) != narrowerRules {
		t.Fatalf("edit copied %q, not the rules applied before it took the lock", edit.Rules)
	}
}

func slicesEqual(a, b []string) bool { return strings.Join(a, "\x00") == strings.Join(b, "\x00") }

func TestRulesApplyNarrowsOnlyAfterYes(t *testing.T) {
	dir, prep, _ := rulesApplyFixture(t)
	writeEdit(t, dir, narrowerRules, "labels: [HR]\nwords: [salary]\n")
	a, out, _ := previewCLI()
	a.stdin = strings.NewReader("")
	if code := a.main(t.Context(), []string{"status", "--config", localstate.PairedCollectorPath(dir)}); code != 0 || !strings.Contains(out.String(), "rules_not_applied") {
		t.Fatalf("status did not report the edit: %d %s", code, out)
	}
	if code, out := rulesCLI(t, strings.NewReader("n\n"), "rules", "apply", "--state-dir", dir); code != 1 || !strings.Contains(out, "Nothing was applied") ||
		!strings.Contains(out, `"all" changes from send automatically to hold for review.`) || strings.Contains(out, "May send more") {
		t.Fatalf("declined apply: %d %s", code, out)
	}
	if rules, _ := appliedPolicy(t, dir, prep); rules != appliedSendRules {
		t.Fatal("a declined apply changed the rules")
	}
	if code, out := rulesCLI(t, strings.NewReader("y\n"), "rules", "apply", "--state-dir", dir); code != 0 || !strings.Contains(out, "Applied.") {
		t.Fatalf("apply: %d %s", code, out)
	}
	rules, list := appliedPolicy(t, dir, prep)
	if rules != narrowerRules || len(list.Words) != 1 || list.Words[0].Text != "salary" || !slicesEqual(list.Labels, []string{"HR"}) {
		t.Fatalf("applied %q %+v", rules, list)
	}
	out.Reset()
	if a.main(t.Context(), []string{"status", "--config", localstate.PairedCollectorPath(dir)}); strings.Contains(out.String(), "rules_not_applied") {
		t.Fatalf("status still reports the applied edit: %s", out)
	}
}

func TestRulesApplyRefusals(t *testing.T) {
	dir, prep, _ := rulesApplyFixture(t)
	writeEdit(t, dir, narrowerRules, "labels: [HR]\n")
	a, _, stderr := previewCLI()
	a.stdin = strings.NewReader("y\n")
	if code := a.main(t.Context(), []string{"rules", "apply", "--state-dir", dir}); code != 1 || !strings.Contains(stderr.String(), "interactive terminal") {
		t.Fatalf("apply without a terminal: %d %s", code, stderr)
	}
	for _, tc := range []struct{ name, rules, private, want string }{
		{"invalid rules", "rules: [", "labels: [HR]\n", "not valid"},
		{"unknown rule key", "rules:\n  - {name: all, match: {}, tier: hold, sometimes: true}\n", "labels: [HR]\n", "not valid"},
		{"invalid private list", narrowerRules, "senders: [Not An Address]\n", "private.yaml"},
		{"unknown private key", narrowerRules, "domains: [example.com]\n", "private.yaml"},
	} {
		writeEdit(t, dir, tc.rules, tc.private)
		if code, out := rulesCLI(t, strings.NewReader("y\n"), "rules", "apply", "--state-dir", dir); code != 1 || !strings.Contains(out, tc.want) {
			t.Errorf("%s: %d %s", tc.name, code, out)
		}
	}
	writeEdit(t, dir, narrowerRules, "labels: [HR]\n")
	_, privatePath := localstate.PairedEditPaths(dir)
	must(t, os.Chmod(privatePath, 0o644))
	if code, out := rulesCLI(t, strings.NewReader("y\n"), "rules", "apply", "--state-dir", dir); code != 1 || !strings.Contains(out, "mode 600") {
		t.Errorf("readable private list: %d %s", code, out)
	}
	must(t, os.Remove(privatePath))
	if code, out := rulesCLI(t, strings.NewReader("y\n"), "rules", "apply", "--state-dir", dir); code != 1 || !strings.Contains(out, "together") {
		t.Errorf("missing private list: %d %s", code, out)
	}
	if rules, _ := appliedPolicy(t, dir, prep); rules != appliedSendRules {
		t.Fatal("a refused apply changed the rules")
	}
}

// editingReader changes the edited rules when the person answers, after Beacon showed the change.
type editingReader struct {
	t      *testing.T
	dir    string
	answer *strings.Reader
}

func (r *editingReader) Read(p []byte) (int, error) {
	writeEdit(r.t, r.dir, "rules:\n  - {name: all, match: {}, tier: never}\n", "labels: [HR]\n")
	return r.answer.Read(p)
}

func TestRulesApplyAppliesOnlyWhatWasShown(t *testing.T) {
	dir, prep, _ := rulesApplyFixture(t)
	writeEdit(t, dir, narrowerRules, "labels: [HR]\n")
	code, out := rulesCLI(t, &editingReader{t, dir, strings.NewReader("y\n")}, "rules", "apply", "--state-dir", dir)
	if code != 1 || !strings.Contains(out, "changed after Beacon showed them") {
		t.Fatalf("apply after the edit changed: %d %s", code, out)
	}
	if rules, _ := appliedPolicy(t, dir, prep); rules != appliedSendRules {
		t.Fatal("a change the person was not shown was applied")
	}
}

func TestRulesApplyNeverWidensFromTerminal(t *testing.T) {
	for _, tc := range []struct{ name, rules, private string }{
		{"rule sends more", "rules:\n  - {name: all, match: {}, tier: send}\n  - {name: more, match: {}, tier: send}\n", "labels: [HR]\n"},
		{"private entry removed", appliedSendRules, "words: [salary]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, prep, _ := rulesApplyFixture(t)
			writeEdit(t, dir, tc.rules, tc.private)
			// No service: nothing is proposed, and nothing is recorded as maybe proposed.
			code, out := rulesCLI(t, strings.NewReader("y\n"), "rules", "apply", "--state-dir", dir)
			if code != 1 || !strings.Contains(out, "May send more or protect less") || !strings.Contains(out, "not reachable") {
				t.Fatalf("widening without a service: %d %s", code, out)
			}
			if _, err := os.Lstat(rulesProposalPath(dir)); !os.IsNotExist(err) {
				t.Fatalf("a request that never reached the service left a record: %v", err)
			}
			j := actTestSocket(t, dir, actsocket.Options{Enabled: []approval.Action{approval.Rules}})
			code, out = rulesCLI(t, strings.NewReader("y\n"), "rules", "apply", "--state-dir", dir)
			if code != 0 || !strings.Contains(out, "Proposed as apr_") || !strings.Contains(out, "passkey") {
				t.Fatalf("widening proposal: %d %s", code, out)
			}
			if rules, list := appliedPolicy(t, dir, prep); rules != appliedSendRules || !slicesEqual(list.Labels, []string{"HR"}) {
				t.Fatal("a widening change was applied from the terminal")
			}
			rec, err := readRulesProposal(dir)
			must(t, err)
			view, _, err := j.Get(rec.Proposal, signalSetupTime)
			must(t, err)
			if view.Type != approval.Rules || !view.ApprovalRequired || view.Params["rules"] != tc.rules {
				t.Fatalf("proposed %+v", view)
			}
			// Asking again finds the same proposal.
			code, out = rulesCLI(t, strings.NewReader("y\n"), "rules", "apply", "--state-dir", dir)
			if code != 0 || !strings.Contains(out, "Already proposed as "+rec.Proposal) {
				t.Fatalf("second apply: %d %s", code, out)
			}
			if n := len(proposalIDs(t, j)); n != 1 {
				t.Fatalf("%d proposals after asking twice", n)
			}
			// Approved with the passkey, the proposal publishes the edit as the applied policy.
			settings, err := actionexec.LoadSettings(dir)
			must(t, err)
			h := settings.Signal.RulesHandler(dir, func() time.Time { return signalSetupTime }, nil)
			resolved, err := h.Resolve(t.Context(), view.Proposal)
			must(t, err)
			frozen, err := resolved.Freeze(view.Proposal, "")
			must(t, err)
			token, err := h.Unlock(&frozen, make([]byte, 32))
			must(t, err)
			must(t, j.ApproveAll([]approval.Frozen{frozen}, []byte("fixture"), nil, signalSetupTime))
			started, err := j.StartAsserted(frozen.ID, signalSetupTime)
			must(t, err)
			must(t, h.Run(t.Context(), j, started, token))
			edit, err := localstate.ReadPairedEdit(dir)
			must(t, err)
			if rules, list := appliedPolicy(t, dir, prep); rules != tc.rules || !localstate.SamePolicy([]byte(rules), list, edit.Rules, edit.Private) {
				t.Fatalf("the approved proposal applied %q %+v", rules, list)
			}
			if code, out := rulesCLI(t, strings.NewReader(""), "rules", "apply", "--state-dir", dir); code != 0 || !strings.Contains(out, "already applied") {
				t.Fatalf("apply after approval: %d %s", code, out)
			}
		})
	}
}

func TestRulesApplyKeepsAnUnconfirmedProposalUnknown(t *testing.T) {
	dir, _, _ := rulesApplyFixture(t)
	writeEdit(t, dir, appliedSendRules, "words: [salary]\n")
	j := actTestSocket(t, dir, actsocket.Options{Enabled: []approval.Action{approval.Rules}})
	// Stop after recording the request and before making it.
	a, _, _ := previewCLI()
	a.stdin, a.pairTerminal = strings.NewReader("y\n"), func() bool { return true }
	a.beforeRulesPropose = func() { panic("stopped") }
	func() {
		defer func() { _ = recover() }()
		a.main(t.Context(), []string{"rules", "apply", "--state-dir", dir})
	}()
	code, text := rulesCLI(t, strings.NewReader("y\n"), "rules", "apply", "--state-dir", dir)
	if code != 1 || !strings.Contains(text, "may already be waiting") || len(proposalIDs(t, j)) != 0 {
		t.Fatalf("apply after an unconfirmed request: %d %s", code, text)
	}
	code, text = rulesCLI(t, strings.NewReader("y\n"), "rules", "apply", "--propose-again", "--state-dir", dir)
	if code != 0 || !strings.Contains(text, "Proposed as") || len(proposalIDs(t, j)) != 1 {
		t.Fatalf("--propose-again: %d %s", code, text)
	}
}

func proposalIDs(t *testing.T, j *approval.Journal) []string {
	t.Helper()
	pending, err := j.Pending(signalSetupTime)
	must(t, err)
	var ids []string
	for _, p := range pending {
		ids = append(ids, p.ID)
	}
	return ids
}

func TestRestrictionsRemoveNeedsTheTypedPrefix(t *testing.T) {
	dir, prep, _ := rulesApplyFixture(t)
	path := localstate.PairedCollectorPath(dir)
	c, _, err := localstate.LoadPairedCollector(dir, prep)
	must(t, err)
	store := collectorRestrictions(c)
	if !store.Configured() {
		t.Fatal("fixture has no restriction binding")
	}
	must(t, store.SetConfirmed("gmail:", true))
	code, out := rulesCLI(t, strings.NewReader(""), "restrictions", "--config", path)
	if code != 0 || !strings.Contains(out, "Confirmed (personal items under these prefixes can be sent):\n  gmail:\n") {
		t.Fatalf("restrictions: %d %s", code, out)
	}
	if code, out := rulesCLI(t, strings.NewReader("calendar:\n"), "restrictions", "remove", "calendar:", "--config", path); code != 1 || !strings.Contains(out, "not a confirmed prefix") {
		t.Fatalf("remove of an unconfirmed prefix: %d %s", code, out)
	}
	if code, out := rulesCLI(t, strings.NewReader("gmail\n"), "restrictions", "remove", "gmail:", "--config", path); code != 1 || !store.Allows("gmail:") {
		t.Fatalf("remove with a mistyped prefix: %d %s", code, out)
	}
	a, _, stderr := previewCLI()
	a.stdin = strings.NewReader("gmail:\n")
	if code := a.main(t.Context(), []string{"restrictions", "remove", "gmail:", "--config", path}); code != 1 || !strings.Contains(stderr.String(), "interactive terminal") || !store.Allows("gmail:") {
		t.Fatalf("remove without a terminal: %d %s", code, stderr)
	}
	if code, out := rulesCLI(t, strings.NewReader("gmail:\n"), "restrictions", "remove", "gmail:", "--config", path); code != 0 || store.Allows("gmail:") {
		t.Fatalf("remove: %d %s", code, out)
	}
	if code, out := rulesCLI(t, strings.NewReader("gmail:\n"), "restrictions", "confirm", "gmail:", "--config", path); code != 2 || store.Allows("gmail:") {
		t.Fatalf("a terminal confirmation: %d %s", code, out)
	}
}

func TestRulesShowAndDoctorReportEdits(t *testing.T) {
	dir, _, _ := rulesApplyFixture(t)
	code, out := rulesCLI(t, strings.NewReader(""), "rules", "show", "--state-dir", dir)
	if code != 0 || !strings.Contains(out, appliedSendRules) || !strings.Contains(out, "Private list: 0 words, 0 senders, 1 labels") || strings.Contains(out, "HR") {
		t.Fatalf("rules show: %d %s", code, out)
	}
	if code, out := rulesCLI(t, strings.NewReader(""), "rules", "show", "--private", "--state-dir", dir); code != 0 || !strings.Contains(out, "labels:\n    - HR\n") {
		t.Fatalf("rules show --private: %d %s", code, out)
	}
	a, _, stderr := previewCLI()
	if code := a.main(t.Context(), []string{"rules", "show", "--private", "--state-dir", dir}); code != 1 || !strings.Contains(stderr.String(), "interactive terminal") {
		t.Fatalf("rules show --private without a terminal: %d %s", code, stderr)
	}
	r := &doctorReport{Findings: []doctorFinding{}}
	c, _, err := localstate.LoadPairedCollector(dir, mustPrep(t, dir))
	must(t, err)
	r.inspectRulesEdit(dir, c)
	if len(r.Findings) != 0 {
		t.Fatalf("doctor without an edit: %+v", r.Findings)
	}
	writeEdit(t, dir, narrowerRules, "labels: [HR]\n")
	r.inspectRulesEdit(dir, c)
	if len(r.Findings) != 1 || r.Findings[0].Code != "rules_not_applied" || r.exit != 1 {
		t.Fatalf("doctor with an edit: %+v", r.Findings)
	}
	if code, out := rulesCLI(t, strings.NewReader(""), "rules", "show", "--state-dir", dir); code != 0 || !strings.Contains(out, "not applied yet") {
		t.Fatalf("rules show with an edit: %d %s", code, out)
	}
}

func mustPrep(t *testing.T, dir string) localstate.SignalPreparation {
	t.Helper()
	_, prep, err := pairedCollectorPrep(dir)
	must(t, err)
	return *prep
}
