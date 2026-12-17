package approval

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"
)

func permitParams() Object {
	return Object{"program": "gh", "subcommand": []any{"pr", "merge"}, "arguments": []any{"12"},
		"options":    []any{Object{"name": "--repo", "value": "o/r"}, Object{"name": "--squash", "value": nil}},
		"as_written": "gh pr merge 12 --repo o/r --squash", "cwd": "/work/repo"}
}

func permitBinding(p Proposal) Binding {
	return Binding{Account: "darwin:user:fixture", Destination: Object{"program": p.Params["program"]}}
}

func TestCommandPermitParams(t *testing.T) {
	must(t, CommandPermit.CheckParams(permitParams()))
	if CommandPermit.ParamsSchema() == nil || !CommandPermit.proposable() || !CommandPermit.local() || CommandPermit.WindowEligible() {
		t.Fatal("permit type flags")
	}
	for name, change := range map[string]func(Object){
		"missing as_written": func(o Object) { delete(o, "as_written") },
		"empty as_written":   func(o Object) { o["as_written"] = "" },
		"long as_written":    func(o Object) { o["as_written"] = strings.Repeat("x", maxWritten+1) },
		"missing cwd":        func(o Object) { delete(o, "cwd") },
		"long cwd":           func(o Object) { o["cwd"] = strings.Repeat("x", maxCwd+1) },
		"path as program":    func(o Object) { o["program"] = "/usr/bin/gh" },
		"extra key":          func(o Object) { o["rule"] = "seed" },
		"bad option":         func(o Object) { o["options"] = []any{Object{"name": "repo", "value": nil}} },
		"embedded not bool":  func(o Object) { o["embedded"] = "yes" },
	} {
		o := permitParams()
		change(o)
		if err := CommandPermit.CheckParams(o); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := CommandPermit.CheckParams(Object{"program": "gh", "subcommand": []any{}, "options": []any{}, "arguments": []any{},
		"as_written": "gh", "cwd": "/w", "extra": 1}); err == nil || err.Error() != "invalid approval field" || err.(Invalid) != "/params/extra" {
		t.Fatalf("extra key: %v", err)
	}
}

func TestCommandPermitJournal(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	dir := scratch(t)
	j, err := OpenJournal(dir, at, "")
	must(t, err)
	t.Cleanup(func() { _ = j.Close() })
	add := func(peer PeerLabel) Proposal {
		t.Helper()
		p, err := j.Add(Request{Type: CommandPermit, Agent: "opencode-build", Reason: "held", Session: "ses_abc", Params: permitParams()}, peer, at)
		must(t, err)
		return p
	}
	// A supervised run's gate can ask, and the permit stays local.
	supervised := add(PeerLabel{RunID: "run_01m6a6ft00e81840g2081040g3"})
	first, second := add(PeerLabel{}), add(PeerLabel{})
	if !first.SignalLocalOnly || !first.BatchEligible() || first.WindowEligible() || first.queuesSignalRecord("approved") {
		t.Fatal("unsafe permit routing")
	}
	post, err := j.Add(Request{Type: Post, Agent: "fixture", Reason: "r", Params: Object{"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "x"}}, PeerLabel{}, at)
	must(t, err)
	freeze := func(p Proposal) Frozen {
		t.Helper()
		f, err := Freeze(p, permitBinding(p), "")
		must(t, err)
		return f
	}
	if _, err := Freeze(first, Binding{Account: "darwin:user:fixture", Destination: Object{"program": "aws"}}, ""); err == nil {
		t.Fatal("froze a binding for another program")
	}
	if _, err := Freeze(first, Binding{Origin: "https://github.com", Account: "x", Destination: Object{"program": "gh"}}, ""); err == nil {
		t.Fatal("froze a permit with a provider origin")
	}
	postFrozen, err := Freeze(post, Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: Object{"workspace": "T1", "channel": "C1", "thread_ts": nil}}, "")
	must(t, err)
	if !errors.Is(j.ApproveAll([]Frozen{freeze(first), postFrozen}, []byte{1}, make([]byte, 32), at), ErrTransition) {
		t.Fatal("a permit shared a batch with a Slack post")
	}
	if !errors.Is(j.ApproveAll([]Frozen{freeze(first)}, nil, nil, at), ErrTransition) {
		t.Fatal("approved without a passkey credential")
	}
	must(t, j.ApproveAll([]Frozen{freeze(first), freeze(second)}, []byte{1}, make([]byte, 32), at))
	_, err = j.StartAsserted(first.ID, at)
	must(t, err)
	if !j.ClaimDispatch(first.ID) {
		t.Fatal("permit could not claim dispatch")
	}
	must(t, j.SetResult(first.ID, Result{ConfirmedBy: "reply", Text: "Allowed once."}, at))
	_, err = j.StartAsserted(second.ID, at) // left started: a restart fails it
	must(t, err)
	must(t, j.Decline(supervised.ID, "Merges go through Beacon.", at))
	v, _, err := j.Get(supervised.ID, at)
	must(t, err)
	if v.Status != "declined" || v.DeclineNote != "Merges go through Beacon." {
		t.Fatalf("decline: %s %q", v.Status, v.DeclineNote)
	}

	must(t, j.Close())
	j, err = OpenJournal(dir, at.Add(time.Minute), "")
	must(t, err)
	for id, want := range map[string]string{first.ID: "executed", second.ID: "failed", supervised.ID: "declined"} {
		v, _, err := j.Get(id, at.Add(time.Minute))
		must(t, err)
		if v.Status != want {
			t.Fatalf("after restart %s is %s, want %s", id, v.Status, want)
		}
		if id == supervised.ID && v.DeclineNote != "Merges go through Beacon." {
			t.Fatal("decline note lost on replay")
		}
		if id == second.ID && (v.Outcome == nil || v.Outcome.Error != GmailRestartBeforeDispatch) {
			t.Fatalf("restart outcome %+v", v.Outcome)
		}
	}
}

func TestCommandPermitAllowedByClickUnderAnOpenWindow(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	dir := scratch(t)
	j, err := OpenJournal(dir, at, "")
	must(t, err)
	t.Cleanup(func() { _ = j.Close() })
	add := func() Frozen {
		t.Helper()
		p, err := j.Add(Request{Type: CommandPermit, Agent: "opencode-build", Reason: "held", Params: permitParams()}, PeerLabel{}, at)
		must(t, err)
		f, err := Freeze(p, permitBinding(p), "")
		must(t, err)
		return f
	}
	before := add()
	if !errors.Is(j.ApprovePermitByClick(before, []byte("cred"), 1, at), ErrTransition) {
		t.Fatal("a click allowed a permit with no window open")
	}
	const vault = "fixture vault"
	must(t, EnrollPasskey(dir, 0, at, []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
	must(t, j.ApproveWindow(nil, []byte("cred"), make([]byte, 32), at, NewWindowGrant(at), nil,
		WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() WindowEnd { return "" }, Bindings: map[Action]bool{Merge: true}}))
	w, err := j.Window(at)
	must(t, err)
	if !errors.Is(j.ApprovePermitByClick(before, []byte("cred"), w.Sequence+1, at), ErrTransition) {
		t.Fatal("a click named another window")
	}
	if !errors.Is(j.ApprovePermitByClick(before, nil, w.Sequence, at), ErrTransition) {
		t.Fatal("a click without a passkey credential")
	}
	post, err := j.Add(Request{Type: Post, Agent: "fixture", Reason: "r", Params: Object{"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "x"}}, PeerLabel{}, at)
	must(t, err)
	postFrozen, err := Freeze(post, Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: Object{"workspace": "T1", "channel": "C1", "thread_ts": nil}}, "")
	must(t, err)
	if !errors.Is(j.ApprovePermitByClick(postFrozen, []byte("cred"), w.Sequence, at), ErrTransition) {
		t.Fatal("a click approved a Slack post")
	}
	must(t, j.ApprovePermitByClick(before, []byte("cred"), w.Sequence, at.Add(time.Second)))
	v, err := j.StartAsserted(before.ID, at.Add(time.Second))
	must(t, err)
	if !j.ClaimDispatch(v.ID) {
		t.Fatal("claim")
	}
	must(t, j.SetResult(v.ID, Result{ConfirmedBy: "reply", Text: "Allowed once."}, at.Add(time.Second)))
	after := add()
	must(t, j.EndWindow(w.Sequence, at.Add(2*time.Second)))
	if !errors.Is(j.ApprovePermitByClick(after, []byte("cred"), w.Sequence, at.Add(3*time.Second)), ErrTransition) {
		t.Fatal("a click allowed a permit after the window ended")
	}
	must(t, j.Close())
	j, err = OpenJournal(dir, at.Add(time.Minute), "")
	must(t, err)
	v, _, err = j.Get(before.ID, at.Add(time.Minute))
	must(t, err)
	if v.Status != "executed" {
		t.Fatalf("after replay the click-approved permit is %s", v.Status)
	}
}

// Approve-all allows command permits proposed while it is open, from any peer including supervised runs,
// with no click, within its own limits; older permits and other actions still wait (DEC-124).
func TestApproveAllAllowsNewCommandPermits(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	dir := scratch(t)
	j, err := OpenJournal(dir, at, "")
	must(t, err)
	t.Cleanup(func() { _ = j.Close() })
	add := func(peer PeerLabel, when time.Time) Frozen {
		t.Helper()
		p, err := j.Add(Request{Type: CommandPermit, Agent: "opencode-build", Reason: "held", Params: permitParams()}, peer, when)
		must(t, err)
		f, err := Freeze(p, permitBinding(p), "")
		must(t, err)
		return f
	}
	allow := func(when time.Time) (string, error) {
		t.Helper()
		id, window, err := j.NextWindowPermit(when)
		if err != nil || id == "" {
			return id, err
		}
		v, _, err := j.Get(id, when)
		must(t, err)
		f, err := Freeze(v.Proposal, permitBinding(v.Proposal), "")
		must(t, err)
		return id, j.ApprovePermitUnderWindow(f, window, when)
	}
	before := add(PeerLabel{}, at)
	if id, _ := allow(at); id != "" {
		t.Fatal("a permit was allowed with no window open")
	}
	const vault = "fixture vault"
	must(t, EnrollPasskey(dir, 0, at, []byte(vault), func([]byte) error { return nil }, func() error { return nil }))
	opened := at.Add(time.Second)
	must(t, j.ApproveWindow(nil, []byte("cred"), make([]byte, 32), opened, NewWindowGrant(opened), nil,
		WindowGuard{VaultHash: sha256.Sum256([]byte(vault)), Changed: func() WindowEnd { return "" }, Bindings: map[Action]bool{Merge: true}}))
	w, err := j.Window(opened)
	must(t, err)
	if id, _ := allow(opened); id != "" {
		t.Fatal("approve-all allowed a permit proposed before it opened")
	}
	if !errors.Is(j.ApprovePermitUnderWindow(before, w.Sequence, opened), ErrTransition) {
		t.Fatal("approve-all allowed an older permit directly")
	}
	// A permit from an agent run Beacon started is covered too, and is not shown as waiting on a passkey.
	now := opened.Add(time.Second)
	fromRun := add(PeerLabel{RunID: "run_01m6a6ft00e81840g2081040g3"}, now)
	if _, _, waiting, _, err := j.ActionStatus(fromRun.ID, now); err != nil || waiting {
		t.Fatalf("a covered permit is shown as waiting on a passkey: %v %v", waiting, err)
	}
	if _, _, waiting, _, err := j.ActionStatus(before.ID, now); err != nil || !waiting {
		t.Fatalf("an older permit is not shown as waiting on a passkey: %v %v", waiting, err)
	}
	id, err := allow(now)
	must(t, err)
	if id != fromRun.ID {
		t.Fatalf("allowed %q, want the run's permit", id)
	}
	v, _, err := j.Get(fromRun.ID, now)
	must(t, err)
	if v.Status != "approved" || !v.WindowAuto || v.ClickWindow != w.Sequence || v.WindowSequence != 0 {
		t.Fatalf("the run's permit: status %s auto %v window %d", v.Status, v.WindowAuto, v.ClickWindow)
	}
	started, err := j.StartAsserted(fromRun.ID, now)
	must(t, err)
	if !j.ClaimDispatch(started.ID) {
		t.Fatal("claim")
	}
	must(t, j.SetResult(started.ID, Result{ConfirmedBy: "reply", Text: "Allowed once."}, now))
	// Other actions are never allowed this way.
	post, err := j.Add(Request{Type: Post, Agent: "fixture", Reason: "r", Params: Object{"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "x"}}, PeerLabel{}, now)
	must(t, err)
	postFrozen, err := Freeze(post, Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: Object{"workspace": "T1", "channel": "C1", "thread_ts": nil}}, "")
	must(t, err)
	if !errors.Is(j.ApprovePermitUnderWindow(postFrozen, w.Sequence, now), ErrTransition) {
		t.Fatal("approve-all allowed a Slack post as a permit")
	}
	// The per-minute limit: the rest wait for the person, and the window stays open.
	for i := 1; i < WindowPermitsPerMinute; i++ {
		add(PeerLabel{}, now)
		if _, err := allow(now); err != nil {
			t.Fatalf("permit %d: %v", i, err)
		}
	}
	waiting := add(PeerLabel{}, now)
	if id, _ := allow(now); id != "" {
		t.Fatal("a permit over the per-minute limit was allowed")
	}
	if !errors.Is(j.ApprovePermitUnderWindow(waiting, w.Sequence, now), Refusal{Code: WindowStartLimit}) {
		t.Fatal("ApprovePermitUnderWindow ignored the limit")
	}
	if open, err := j.Window(now); err != nil || open == nil {
		t.Fatal("the permit limit ended the window")
	}
	later := now.Add(time.Minute)
	if id, err := allow(later); err != nil || id != waiting.ID {
		t.Fatalf("after a minute: %q %v", id, err)
	}
	// After the window ends, permits wait again; replay keeps what approve-all allowed.
	must(t, j.EndWindow(w.Sequence, later))
	after := add(PeerLabel{}, later)
	if id, _ := allow(later.Add(time.Second)); id != "" || !errors.Is(j.ApprovePermitUnderWindow(after, w.Sequence, later.Add(time.Second)), ErrTransition) {
		t.Fatal("a permit was allowed after the window ended")
	}
	must(t, j.Close())
	j, err = OpenJournal(dir, later.Add(time.Minute), "")
	must(t, err)
	v, _, err = j.Get(fromRun.ID, later.Add(time.Minute))
	must(t, err)
	if v.Status != "executed" || !v.WindowAuto {
		t.Fatalf("after replay the run's permit is %s, auto %v", v.Status, v.WindowAuto)
	}
	if v, _, err := j.Get(before.ID, later.Add(time.Minute)); err != nil || v.Status != "pending" {
		t.Fatalf("the older permit after replay: %s %v", v.Status, err)
	}
}
