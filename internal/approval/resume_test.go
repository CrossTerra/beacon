package approval

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const resumeSession = "ses_dcb1a19a1ffeabcdefghijklmn"

type resumeFixture struct {
	t   *testing.T
	j   *Journal
	dir string
}

// launch records a confirmed launch of a run that is still working.
func (f resumeFixture) launch(checkout, worktree, checkoutID string, at time.Time) Proposal {
	f.t.Helper()
	params := Object{"checkout": checkout, "prompt": "original brief", "model": "test/model"}
	if worktree != "" {
		params["worktree"] = worktree
	}
	p, err := f.j.Add(Request{Type: Run, Agent: "fixture", Reason: "fixture", Params: params}, PeerLabel{}, at)
	must(f.t, err)
	fr, err := Freeze(p, Binding{Account: "linux:user:fixture", Destination: Object{"checkout_id": checkoutID, "branch": "main"}}, "")
	must(f.t, err)
	must(f.t, f.j.ApproveAll([]Frozen{fr}, []byte("fixture-assertion"), nil, at))
	_, err = f.j.StartAsserted(p.ID, at)
	must(f.t, err)
	_, err = f.j.ClaimRunDispatch(p.ID, 42, at)
	must(f.t, err)
	must(f.t, f.j.SetResult(p.ID, Result{ConfirmedBy: "reply"}, at))
	must(f.t, f.j.RecordRunner(p.ID, RunnerEvent{Kind: RunnerWorking}, at))
	return p
}

func (f resumeFixture) end(p Proposal, event RunnerEvent, at time.Time) {
	f.t.Helper()
	must(f.t, f.j.RecordRunner(p.ID, event, at))
	must(f.t, f.j.RecordRunner(p.ID, RunnerEvent{Kind: RunnerClosed}, at))
}

func (f *resumeFixture) restart(at time.Time, crashed ...string) {
	f.t.Helper()
	must(f.t, f.j.Close())
	f.j = open(f.t, f.dir, at)
	must(f.t, f.j.RecoverRuns(at, func(runDir string) string {
		for _, runner := range crashed {
			if filepath.Base(runDir) == runner {
				return resumeSession
			}
		}
		return ""
	}))
}

func TestOnlyRunsARestartStoppedAreOfferedOnce(t *testing.T) {
	f := &resumeFixture{t: t, dir: scratch(t)}
	f.j = open(t, f.dir, t0)
	failed := func(code string, restart bool, session string) RunnerEvent {
		return RunnerEvent{Kind: RunnerFailed, Error: code, Restart: restart, SessionID: session}
	}
	shutdown := f.launch("repo", "wt1", "vol:1/inode:2", t0)
	f.end(shutdown, failed(RunStoppedAtQuit, true, resumeSession), t0)
	for _, ending := range []RunnerEvent{
		{Kind: RunnerFinished, Text: "done", SessionID: resumeSession},
		failed("exit_1", false, resumeSession),
		failed("output_too_large", false, ""),
		failed("stopped", false, resumeSession),                 // the person's Stop run
		failed(RunInterrupted, false, resumeSession),            // OpenCode exited 130 on its own
		failed(RunStoppedAtQuit, true, ""),                      // no captured session
		failed("supervisor_ended", false, ""),                   // the reaper ended without a leader exit
		{Kind: RunnerFinished, Text: "done after the shutdown"}, // finished before cleanup
	} {
		f.end(f.launch("other", "", "vol:1/inode:3", t0), ending, t0)
	}
	crashed := f.launch("repo", "", "vol:1/inode:4", t0)
	crashedNoSession := f.launch("other", "", "vol:1/inode:5", t0)
	// The leader exited on its own, or the person stopped it, and the service crashed before
	// recording the outcome: the reaper never wrote a stop receipt for it.
	endedOnItsOwn := f.launch("other", "", "vol:1/inode:7", t0)
	for _, p := range []Proposal{crashed, crashedNoSession, endedOnItsOwn} {
		must(t, os.MkdirAll(filepath.Join(f.dir, "runs", p.RunnerID), 0o700))
	}
	for _, p := range []Proposal{crashed, crashedNoSession} {
		must(t, PersistRunStop(f.dir, p.RunnerID, 42))
	}
	never, err := f.j.Add(Request{Type: Run, Agent: "fixture", Reason: "fixture",
		Params: Object{"checkout": "repo", "prompt": "never launched", "model": "test/model"}}, PeerLabel{}, t0)
	must(t, err)
	fr, err := Freeze(never, Binding{Account: "linux:user:fixture", Destination: Object{"checkout_id": "vol:1/inode:6", "branch": "main"}}, "")
	must(t, err)
	must(t, f.j.ApproveAll([]Frozen{fr}, []byte("fixture-assertion"), nil, t0))
	_, err = f.j.StartAsserted(never.ID, t0)
	must(t, err)

	at := t0.Add(time.Minute)
	f.restart(at, crashed.RunnerID, endedOnItsOwn.RunnerID)
	if v, _, err := f.j.Get(endedOnItsOwn.ID, at); err != nil || v.RunnerState != RunnerClosed || v.RunOutcome.Error != RunInterrupted {
		t.Fatalf("recovery did not close the run that ended on its own: %v", err)
	}
	if v, _, err := f.j.Get(never.ID, at); err != nil || v.Status != "failed" {
		t.Fatalf("a start without a permit was not recovered as never launched: %v", err)
	}
	runs, err := f.j.InterruptedRuns()
	must(t, err)
	want := []InterruptedRun{
		{RunnerID: shutdown.RunnerID, Checkout: "repo", Worktree: "wt1", Model: "test/model", CheckoutID: "vol:1/inode:2", EndedAt: t0},
		{RunnerID: crashed.RunnerID, Checkout: "repo", Model: "test/model", CheckoutID: "vol:1/inode:4", EndedAt: at},
	}
	if len(runs) != len(want) || runs[0] != want[0] || runs[1] != want[1] {
		t.Fatalf("interrupted runs = %+v, want %+v", runs, want)
	}
	var resumes []Proposal
	for _, r := range runs {
		p, err := f.j.AddResume(r, at)
		must(t, err)
		params := Object{"checkout": r.Checkout, "model": r.Model, "prompt": ResumePrompt, "continue": r.RunnerID}
		if r.Worktree != "" {
			params["worktree"] = r.Worktree
		}
		if !p.BeaconResume || p.Agent != ResumeAgent || p.Reason != ResumeReason(r.RunnerID, r.EndedAt) || p.Status != "pending" ||
			!p.ExpiresAt.Equal(at.Add(Lifetime)) || !ValidID(p.RunnerID, "run") || p.WindowEligible() || !p.BatchEligible() ||
			len(p.Params) != len(params) || p.Params["worktree"] != params["worktree"] || p.Params["continue"] != r.RunnerID ||
			p.Params["prompt"] != ResumePrompt || p.Params["model"] != r.Model || p.Params["checkout"] != r.Checkout {
			t.Fatalf("unexpected resume proposal %+v", p)
		}
		resumes = append(resumes, p)
		if _, err := f.j.AddResume(r, at); !errors.Is(err, ErrTransition) {
			t.Fatalf("a second resume proposal for one run: %v", err)
		}
	}
	// A restart before the check is recorded still finds both proposals in the journal.
	f.restart(at)
	if runs, err := f.j.InterruptedRuns(); err != nil || len(runs) != 0 {
		t.Fatalf("offered again after replay: %+v %v", runs, err)
	}
	must(t, f.j.MarkResumesChecked(at))
	before, err := os.ReadFile(filepath.Join(f.dir, journalName))
	must(t, err)
	must(t, f.j.MarkResumesChecked(at))
	after, err := os.ReadFile(filepath.Join(f.dir, journalName))
	must(t, err)
	if len(after) != len(before) {
		t.Fatal("a check with nothing new wrote to the journal")
	}

	// A resumed run that a later restart stops qualifies in its own right.
	resumed := resumes[1]
	fr, err = Freeze(resumed, Binding{Account: "linux:user:fixture", Destination: Object{"checkout_id": "vol:1/inode:4", "branch": "main"}}, "")
	must(t, err)
	must(t, f.j.ApproveAll([]Frozen{fr}, []byte("fixture-assertion"), nil, at))
	_, err = f.j.StartAsserted(resumed.ID, at)
	must(t, err)
	_, err = f.j.ClaimRunDispatch(resumed.ID, 43, at)
	must(t, err)
	must(t, f.j.SetResult(resumed.ID, Result{ConfirmedBy: "reply"}, at))
	must(t, f.j.RecordRunner(resumed.ID, RunnerEvent{Kind: RunnerWorking}, at))
	f.end(Proposal{ID: resumed.ID}, failed(RunStoppedAtQuit, true, resumeSession), at)
	f.restart(at.Add(time.Minute))
	runs, err = f.j.InterruptedRuns()
	must(t, err)
	if len(runs) != 1 || runs[0].RunnerID != resumed.RunnerID {
		t.Fatalf("the interrupted resumed run was not offered: %+v", runs)
	}
}

func TestRestartMarkerOnlyOnServiceStopFailures(t *testing.T) {
	for _, event := range []RunnerEvent{
		{Kind: RunnerFinished, Text: "done", Restart: true},
		{Kind: RunnerFailed, Error: "stopped", Restart: true},
		{Kind: RunnerFailed, Error: "output_too_large", Restart: true},
		{Kind: RunnerWorking, Restart: true},
	} {
		if err := event.check(); err == nil {
			t.Fatalf("accepted a restart marker on %+v", event)
		}
	}
	for _, code := range []string{RunStoppedAtQuit, RunInterrupted} {
		if err := (RunnerEvent{Kind: RunnerFailed, Error: code, Restart: true}).check(); err != nil {
			t.Fatalf("refused the restart marker on %s: %v", code, err)
		}
	}
}

func resumeFixtureWithTwo(t *testing.T) (*resumeFixture, []Frozen) {
	f := &resumeFixture{t: t, dir: scratch(t)}
	f.j = open(t, f.dir, t0)
	var frozen []Frozen
	for i, id := range []string{"vol:1/inode:2", "vol:1/inode:3"} {
		p := f.launch([]string{"repo", "other"}[i], "", id, t0)
		f.end(p, RunnerEvent{Kind: RunnerFailed, Error: RunStoppedAtQuit, Restart: true, SessionID: resumeSession}, t0)
	}
	at := t0.Add(time.Minute)
	f.restart(at)
	runs, err := f.j.InterruptedRuns()
	must(t, err)
	for _, r := range runs {
		p, err := f.j.AddResume(r, at)
		must(t, err)
		fr, err := Freeze(p, Binding{Account: "linux:user:fixture", Destination: Object{"checkout_id": r.CheckoutID, "branch": "main"}}, "")
		must(t, err)
		frozen = append(frozen, fr)
	}
	if len(frozen) != 2 {
		t.Fatal("fixture did not produce two resume proposals")
	}
	return f, frozen
}

func TestResumeProposalsShareOnlyTheirOwnOrdinaryBatch(t *testing.T) {
	f, frozen := resumeFixtureWithTwo(t)
	at := t0.Add(time.Minute)
	challenge := make([]byte, 32)
	ordinary, err := f.j.Add(Request{Type: Run, Agent: "fixture", Reason: "fixture",
		Params: Object{"checkout": "third", "prompt": "fixture", "model": "test/model"}}, PeerLabel{}, at)
	must(t, err)
	ordinaryFrozen, err := Freeze(ordinary, Binding{Account: "linux:user:fixture", Destination: Object{"checkout_id": "vol:1/inode:9", "branch": "main"}}, "")
	must(t, err)
	merge, err := f.j.Add(mergeRequest(), PeerLabel{}, at)
	must(t, err)
	mergeFrozen, err := Freeze(merge, Binding{Origin: "https://api.github.com", Account: "github:user:1",
		Destination: Object{"repository_id": int64(1), "pr": int64(140), "base": "main"}}, "")
	must(t, err)
	for _, items := range [][]Frozen{{frozen[0], ordinaryFrozen}, {frozen[0], mergeFrozen}, {ordinaryFrozen, mergeFrozen}} {
		if err := f.j.ApproveAll(items, []byte("fixture-assertion"), challenge, at); !errors.Is(err, ErrTransition) {
			t.Fatalf("a mixed batch was approved: %v", err)
		}
	}
	must(t, f.j.ApproveAll(frozen, []byte("fixture-assertion"), challenge, at))
	for _, fr := range frozen {
		v, _, err := f.j.Get(fr.ID, at)
		must(t, err)
		if v.Status != "approved" || v.Frozen == nil || v.Frozen.Hash != fr.Hash {
			t.Fatalf("the batch did not approve the listed resume run: %s", v.Status)
		}
	}
	if v, _, err := f.j.Get(ordinary.ID, at); err != nil || v.Status != "pending" {
		t.Fatal("an unlisted run was approved")
	}
	must(t, f.j.Close())
	f.j = open(t, f.dir, at) // the committed batch replays
	if _, err := f.j.StartAsserted(frozen[0].ID, at); !errors.Is(err, ErrTransition) {
		t.Fatalf("a restart restored an approval: %v", err)
	}
}

func TestApproveAllNeverCoversResumeProposals(t *testing.T) {
	f, frozen := resumeFixtureWithTwo(t)
	at := t0.Add(time.Minute)
	must(t, EnrollPasskey(f.dir, 0, at, []byte("fixture vault"), func([]byte) error { return nil }, func() error { return nil }))
	openWindow := func(items []Frozen) error {
		return f.j.ApproveWindow(items, []byte("cred"), make([]byte, 32), at, NewWindowGrant(at), nil,
			WindowGuard{VaultHash: sha256.Sum256([]byte("fixture vault")), Changed: func() WindowEnd { return "" }})
	}
	if err := openWindow(frozen[:1]); err == nil {
		t.Fatal("a resume proposal joined a window's opening sheet")
	}
	must(t, openWindow(nil))
	for _, fr := range frozen {
		v, status, err := f.j.WindowRequest(fr.ID, at)
		must(t, err)
		if status.Covered || status.Reason != "individual_approval_required" || v.Status != "pending" {
			t.Fatalf("an open window covers a resume proposal: %+v", status)
		}
	}
}

func TestResumeProposalKeepsTheInterruptedModel(t *testing.T) {
	f, frozen := resumeFixtureWithTwo(t)
	v, _, err := f.j.Get(frozen[0].ID, t0.Add(time.Minute))
	must(t, err)
	binding := Binding{Account: "linux:user:fixture", Destination: Object{"checkout_id": "vol:1/inode:2", "branch": "main"}}
	if _, err := Freeze(v.Proposal, binding, "test/other"); err == nil {
		t.Fatal("froze a resume proposal with a different model")
	}
	if fr, err := Freeze(v.Proposal, binding, "test/model"); err != nil || fr.OriginalModel != "" {
		t.Fatalf("refused the interrupted run's own model: %v", err)
	}
}
