package approval

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

var t0 = time.Unix(1_800_000_000, 0).UTC()

func scratch(t *testing.T) string { return filepath.Join(t.TempDir(), "state") }

func TestPlaybookConfirmationMarker(t *testing.T) {
	confirmationMarker(t, func(j *Journal, at time.Time) error { return j.RecordPlaybookConfirmation(at) }, "playbook_confirm_asserted", "")
}

func TestDecisionAssertionMarker(t *testing.T) {
	for _, kind := range []string{PlaybookDecline, PlaybookWithdraw} {
		t.Run(kind, func(t *testing.T) {
			confirmationMarker(t, func(j *Journal, at time.Time) error { return j.RecordDecisionAssertion(kind, at) }, "decision_asserted", kind)
		})
	}
}

func confirmationMarker(t *testing.T, record func(*Journal, time.Time) error, frameKind, decisionKind string) {
	t.Helper()
	dir := scratch(t)
	j := open(t, dir, t0)
	if err := record(j, t0); !errors.Is(err, ErrTransition) {
		t.Fatalf("marker without enrollment: %v", err)
	}
	must(t, EnrollPasskey(dir, 0, t0, []byte("sealed fixture"), func([]byte) error { return nil }, func() error { return nil }))
	at := t0.Add(time.Second)
	must(t, record(j, at))
	must(t, j.Close())

	b, err := os.ReadFile(filepath.Join(dir, journalName))
	must(t, err)
	r := bufio.NewReader(bytes.NewReader(b))
	var last []byte
	for {
		payload, err := readFrameBody(r)
		if errors.Is(err, io.EOF) {
			break
		}
		must(t, err)
		last = payload
	}
	expected := map[string]any{"kind": frameKind, "at": at.UnixMilli()}
	if decisionKind != "" {
		expected["note"] = decisionKind
	}
	want, err := json.Marshal(expected)
	must(t, err)
	var marker map[string]any
	must(t, json.Unmarshal(last, &marker))
	got, err := json.Marshal(marker)
	must(t, err)
	if !bytes.Equal(got, want) {
		t.Fatalf("marker persisted more than its time and kind: %s", got)
	}
	j = open(t, dir, at)
	s := signalFake(t)
	drain(t, j, s, who, DrainResult{}) // replay creates no delivery entry for the marker
	put(t, j, mergeRequest())
	drain(t, j, s, who, DrainResult{Sent: 1})
	if len(s.keys) != 1 || s.keys[0] != key(j, 1) {
		t.Fatal("marker consumed a Signal sequence")
	}
}

func TestJournalCloseWithInheritedInstanceDescriptor(t *testing.T) {
	startupErr := errors.New("fixture startup failed")
	for _, tc := range []struct {
		name     string
		callback bool
		reaper   bool
		want     error
	}{
		{"plain journal close", false, false, nil},
		{"setup check-only close", true, false, nil},
		{"startup fails before handoff", true, false, startupErr},
		{"startup fails after handoff", true, true, startupErr},
		{"load fails without reaper", true, false, ErrPrivate},
		{"load fails with reaper", true, true, ErrPrivate},
		{"replay fails without startup", false, false, ErrCorrupt},
		{"replay fails after check-only startup", true, false, ErrCorrupt},
		{"replay fails with reaper", true, true, ErrCorrupt},
		{"serve closes after reaper exits", true, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := scratch(t)
			if tc.want == ErrCorrupt || tc.want == ErrPrivate {
				must(t, PrivateDir(dir))
				path := filepath.Join(dir, journalName)
				must(t, os.WriteFile(path, []byte("bad journal"), 0o600))
				if tc.want == ErrPrivate {
					must(t, os.Chmod(path, 0o644))
				}
			}
			keep := func(lock *InstanceLock) {
				// A duplicate retains the same flock, just as a forked child's copy does.
				fd, err := unix.FcntlInt(lock.local.file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
				must(t, err)
				t.Cleanup(func() { must(t, unix.Close(fd)) })
			}
			done := make(chan struct{})
			var cleaned bool
			stop := func() error {
				cleaned = true
				next, err := LockInstance(dir)
				if next != nil {
					must(t, CloseInstance(dir, next))
				}
				if !errors.Is(err, ErrLocked) {
					t.Errorf("cleanup ran without the instance lock: %v", err)
				}
				close(done)
				return nil
			}
			var startup JournalStartup
			if tc.callback {
				startup = func(lock *InstanceLock) (func() error, error) {
					keep(lock)
					if tc.reaper {
						must(t, lock.StartReaper(done, func(*os.File) error { return nil }))
						if tc.want == startupErr {
							return stop, startupErr
						}
						return stop, nil
					}
					if tc.want == startupErr {
						return nil, lock.StartReaper(done, func(*os.File) error { return startupErr })
					}
					return nil, nil
				}
			}
			j, err := OpenJournalBeforeReplayWaiting(dir, func() time.Time {
				if !tc.callback {
					lock, ok := heldLocks.Load(dir)
					if !ok {
						t.Fatal("no lock during replay")
					}
					keep(lock.(*InstanceLock))
				}
				return t0
			}, "", startup, nil)
			if j != nil {
				defer j.Close()
			}
			if !errors.Is(err, tc.want) || (j == nil) != (tc.want != nil) {
				t.Fatalf("open: journal present=%t, got %v, want %v", j != nil, err, tc.want)
			}
			if j != nil {
				if cleaned {
					t.Fatal("successful open ran failure cleanup")
				}
				if tc.reaper {
					must(t, stop())
				}
				must(t, j.Close())
			}
			if tc.reaper && !cleaned {
				t.Error("reaper was not waited for before close")
			}
			next, err := LockInstance(dir)
			if err != nil {
				t.Fatalf("incidental descriptor retained a released lock: %v", err)
			}
			must(t, CloseInstance(dir, next))
		})
	}
}

func open(t *testing.T, dir string, at time.Time) *Journal {
	t.Helper()
	j, err := OpenJournal(dir, at, "")
	must(t, err)
	t.Cleanup(func() { j.Close() })
	return j
}

func mergeRequest() Request {
	return Request{Type: Merge, Agent: "bosun", Session: "ses_1", Reason: "Because.", Params: Object{
		"repo": "CrossTerra/signal", "number": int64(140), "base": "main", "head": strings.Repeat("a", 40), "method": "squash",
	}}
}

func runRequest() Request {
	return Request{Type: Run, Agent: "bosun", Reason: "Because.", Params: Object{
		"checkout": "signal", "prompt": "Read it.", "model": "anthropic/claude-opus-5",
	}}
}

func put(t *testing.T, j *Journal, r Request) Proposal {
	t.Helper()
	p, err := j.Add(r, PeerLabel{}, t0)
	must(t, err)
	return p
}

func freeze(t *testing.T, p Proposal, model string) Frozen {
	t.Helper()
	b := Binding{"https://api.github.com", "github:user:123", Object{"repository_id": int64(456), "pr": p.Params["number"], "base": "main"}}
	if p.Type == Run {
		b = Binding{"", "linux:user:winton", Object{"checkout_id": "x", "branch": "main"}}
	}
	f, err := Freeze(p, b, model)
	must(t, err)
	return f
}

func status(t *testing.T, j *Journal, id string, at time.Time, want string) View {
	t.Helper()
	v, _, err := j.Get(id, at)
	must(t, err)
	if v.Status != want {
		t.Fatalf("proposal is %s, want %s", v.Status, want)
	}
	return v
}

func TestRecoveryNeverRestartsAnApproval(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	a, b, c, d := put(t, j, mergeRequest()), put(t, j, mergeRequest()), put(t, j, mergeRequest()), put(t, j, mergeRequest())
	for _, p := range []Proposal{a, b, c} {
		must(t, j.Approve(freeze(t, p, ""), t0))
	}
	for _, p := range []Proposal{b, c} {
		f, err := j.Start(p.ID, t0)
		must(t, err)
		if f.Hash != freeze(t, p, "").Hash {
			t.Fatal("start returned another action")
		}
	}
	result := Result{ConfirmedBy: "reply", Native: "github:merge:" + strings.Repeat("b", 40)}
	must(t, j.SetResult(c.ID, result, t0))
	must(t, j.Close()) // no Shutdown: simulate process death after the last durable frame
	at := t0.Add(time.Minute)
	j = open(t, dir, at)
	status(t, j, a.ID, at, "expired")
	status(t, j, b.ID, at, "outcome_unknown")
	status(t, j, c.ID, at, "executed")
	status(t, j, d.ID, at, "pending")
	for _, p := range []Proposal{a, b, c, d} {
		if _, err := j.Start(p.ID, at); !errors.Is(err, ErrTransition) {
			t.Fatalf("restarted a pre-crash proposal: %v", err)
		}
	}
	if err := j.SetResult(b.ID, result, at); !errors.Is(err, ErrTransition) {
		t.Fatalf("reply settled an unknown: %v", err)
	}
	result.ConfirmedBy = "read_back"
	must(t, j.SetResult(b.ID, result, at))
	if err := j.SetResult(b.ID, result, at); !errors.Is(err, ErrTransition) {
		t.Fatalf("settled twice: %v", err)
	}
	before := j.DeliveryStatus()
	must(t, j.Close())
	j = open(t, dir, at.Add(time.Second))
	if j.DeliveryStatus() != before {
		t.Fatal("second recovery appended more records")
	}
	status(t, j, b.ID, at, "executed")
}

func TestMergeEvidenceIsLocalAndLegacyApprovalStillLoads(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	legacy := freeze(t, put(t, j, mergeRequest()), "")
	p := put(t, j, mergeRequest())
	normal := freeze(t, p, "")
	r := Resolved{Binding: normal.Binding, MergeEvidence: MergeEvidenceWorkflowRuns}
	fallback, err := r.Freeze(p, "")
	must(t, err)
	if normal.Hash != fallback.Hash || normal.ParamsHash != fallback.ParamsHash {
		t.Fatal("local evidence changed the Signal hashes")
	}
	invalid := fallback
	invalid.MergeEvidence = "unknown"
	if err := j.Approve(invalid, t0); err != ErrStale {
		t.Fatalf("unknown mode was accepted: %v", err)
	}
	run := put(t, j, runRequest())
	invalid = freeze(t, run, "")
	invalid.MergeEvidence = MergeEvidenceWorkflowRuns
	if err := j.Approve(invalid, t0); err != ErrStale {
		t.Fatalf("merge evidence was accepted for a run: %v", err)
	}
	b, err := json.Marshal(legacy)
	must(t, err)
	o, err := ParseObject(b)
	must(t, err)
	if _, ok := o["merge_evidence"]; ok {
		t.Fatal("normal approval wrote the mode")
	}
	must(t, j.Approve(legacy, t0))
	must(t, j.Approve(fallback, t0))
	must(t, j.Close())
	at := t0.Add(time.Second)
	j = open(t, dir, at)
	for _, want := range []Frozen{legacy, fallback} {
		v := status(t, j, want.ID, at, "expired")
		if v.Frozen.Hash != want.Hash || v.Frozen.MergeEvidence != want.MergeEvidence {
			t.Fatal("reopening the journal changed the approval hash or mode")
		}
	}
}

func TestJournalRejectsInvalidFrozenMergeEvidence(t *testing.T) {
	for _, mode := range []MergeEvidence{"unknown", MergeEvidenceJobs, MergeEvidenceWorkflowRuns} {
		t.Run(string(mode), func(t *testing.T) {
			dir := scratch(t)
			j := open(t, dir, t0)
			// Neither an unknown mode nor a merge-only mode on a run can be replayed.
			p := put(t, j, runRequest())
			f := freeze(t, p, "")
			f.MergeEvidence = mode
			must(t, appendFrame(j.file, frame{Kind: "approved", ID: p.ID, Seq: j.lastSeq + 1, Nonce: nonce(), At: t0.UnixMilli(), Frozen: &f}))
			must(t, j.Close())
			replayed, err := OpenJournal(dir, t0, "")
			if err == nil {
				must(t, replayed.Close())
			}
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("replaying invalid evidence got %v, want %v", err, ErrCorrupt)
			}
		})
	}
	for _, raw := range []string{`{"merge_evidence":null}`, `{"merge_evidence":""}`} {
		var f Frozen
		if err := json.Unmarshal([]byte(raw), &f); err != Invalid("/merge_evidence") {
			t.Fatalf("explicit empty mode gave %v, want invalid evidence", err)
		}
	}
}

func TestFrozenBindingAndShutdown(t *testing.T) {
	j := open(t, scratch(t), t0)
	m, r, p := put(t, j, mergeRequest()), put(t, j, runRequest()), put(t, j, mergeRequest())
	f := freeze(t, m, "")
	if _, err := Freeze(m, f.Binding, "openai/gpt-6"); err != Invalid("/params/model") {
		t.Fatal("non-run model edit was allowed")
	}
	f.Params["head"] = strings.Repeat("b", 40)
	if err := j.Approve(f, t0); err != ErrStale {
		t.Fatalf("tampered snapshot: %v", err)
	}
	old := freeze(t, m, "")
	must(t, j.Decline(m.ID, "No.", t0))
	if err := j.Approve(old, t0); err != ErrTransition {
		t.Fatalf("approved a stale snapshot: %v", err)
	}
	edited := freeze(t, r, "openai/gpt-6")
	if r.ParamsHash == edited.ParamsHash || edited.OriginalModel != "anthropic/claude-opus-5" || !ValidID(r.RunnerID, "run") {
		t.Fatal("model edit lost the original model or digest")
	}
	var w sync.WaitGroup
	results := make(chan error, 8)
	for range cap(results) {
		w.Add(1)
		go func() { defer w.Done(); results <- j.Approve(edited, t0) }()
	}
	w.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else if err != ErrTransition {
			t.Fatal(err)
		}
	}
	if success != 1 {
		t.Fatalf("snapshot was consumed %d times", success)
	}
	must(t, j.Shutdown(t0))
	status(t, j, r.ID, t0, "expired")
	if _, err := j.Start(r.ID, t0); err != ErrStopping {
		t.Fatal("shutdown did not disable start")
	}
	if err := j.Approve(freeze(t, p, ""), t0); err != ErrStopping {
		t.Fatal("shutdown did not disable approval")
	}
}

func TestFrozenModelVariantHash(t *testing.T) {
	j := open(t, scratch(t), t0)
	r := runRequest()
	r.Params["model"] = "test/model#medium"
	p := put(t, j, r)
	high := freeze(t, p, "test/model#high")
	low := freeze(t, p, "test/model#low")
	if high.Hash == low.Hash || high.ParamsHash == low.ParamsHash || high.OriginalModel != r.Params["model"] {
		t.Fatal("freeze did not bind the full model variant")
	}
	high.Params["model"] = "test/model#low"
	if err := j.Approve(high, t0); err != ErrStale {
		t.Fatalf("variant changed after freeze: got %v, want ErrStale", err)
	}
	must(t, j.Approve(low, t0))
	drain(t, j, signalFake(t, "runner_variant_records"), who, DrainResult{Sent: 2})
}

func TestExpiryAndConcurrentSweep(t *testing.T) {
	j := open(t, scratch(t), t0)
	p := put(t, j, mergeRequest())
	must(t, j.Approve(freeze(t, p, ""), t0))
	if _, err := j.Start(p.ID, t0.Add(startWindow+time.Millisecond)); err != ErrTransition {
		t.Fatal("late start was allowed")
	}
	status(t, j, p.ID, t0.Add(startWindow+time.Second), "expired")
	const n = 10
	for range n {
		put(t, j, mergeRequest())
	}
	pending, err := j.Pending(t0.Add(Lifetime - time.Millisecond))
	must(t, err)
	if len(pending) != n {
		t.Fatal("proposals expired early")
	}
	var w sync.WaitGroup
	for range n {
		w.Add(1)
		go func() {
			defer w.Done()
			p, err := j.Pending(t0.Add(Lifetime))
			if err != nil || len(p) != 0 {
				t.Errorf("late pending: %d, %v", len(p), err)
			}
		}()
	}
	w.Wait()
	if s := j.DeliveryStatus(); s.Waiting != 2*n+3 {
		t.Fatalf("duplicate or missing expiries: %+v", s)
	}
}

func TestAppendOnlyAndTornTail(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	p := put(t, j, mergeRequest())
	path := filepath.Join(dir, journalName)
	prefix, err := os.ReadFile(path)
	must(t, err)
	_, err = j.Withdraw(p.ID, "", t0)
	must(t, err)
	all, err := os.ReadFile(path)
	must(t, err)
	must(t, j.Close())
	if !bytes.HasPrefix(all, prefix) || len(all) <= len(prefix) {
		t.Fatal("withdraw changed prior bytes instead of appending")
	}
	for _, length := range []int{3, headerSize, len(all) - len(prefix) - 1} {
		dir := scratch(t)
		must(t, PrivateDir(dir))
		path := filepath.Join(dir, journalName)
		must(t, os.WriteFile(path, all[:len(prefix)+length], 0o600))
		reopened := open(t, dir, t0)
		status(t, reopened, p.ID, t0, "pending")
		clean, err := os.ReadFile(path)
		must(t, err)
		if !bytes.Equal(clean, prefix) {
			t.Fatalf("torn frame repair at length %d changed committed prefix", length)
		}
		_, err = reopened.Withdraw(p.ID, "", t0)
		must(t, err)
	}
	all[len(all)-1] ^= 1
	must(t, os.WriteFile(path, all, 0o600))
	if _, err := OpenJournal(dir, t0, ""); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("accepted a complete corrupt frame: %v", err)
	}
	after, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(after, all) {
		t.Fatal("a checksum error truncated the file")
	}
	must(t, os.WriteFile(path, nil, 0o600))
	if _, err := OpenJournal(dir, t0, ""); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("empty existing journal reset its id: %v", err)
	}
}

func TestWriteFailureIsNeverAuthority(t *testing.T) {
	dir := scratch(t)
	fail := false
	j, err := openJournal(dir, t0, "", journalHooks{newID, nonce, func(f *os.File) error {
		if fail {
			return os.ErrInvalid
		}
		return syncJournal(f)
	}})
	must(t, err)
	t.Cleanup(func() { j.Close() })
	p := put(t, j, mergeRequest())
	must(t, j.Approve(freeze(t, p, ""), t0))
	fail = true
	if _, err := j.Start(p.ID, t0); err != ErrJournalIO {
		t.Fatalf("start allowed after failed sync: %v", err)
	}
	if _, err := j.Start(p.ID, t0); err != ErrJournalIO {
		t.Fatalf("retry allowed after failed sync: %v", err)
	}
	must(t, j.Close())
	reopened := open(t, dir, t0)
	// The complete start reached the durable prefix by Close, but no handler was ever given authority.
	status(t, reopened, p.ID, t0, "outcome_unknown")
}

func TestFailUnclaimedDistinguishesAFreshWriteFailure(t *testing.T) {
	dir := scratch(t)
	fail := false
	j, err := openJournal(dir, t0, "", journalHooks{newID, nonce, func(f *os.File) error {
		if fail {
			return os.ErrInvalid
		}
		return syncJournal(f)
	}})
	must(t, err)
	t.Cleanup(func() { j.Close() })
	p := put(t, j, mergeRequest())
	must(t, j.Approve(freeze(t, p, ""), t0))
	_, err = j.Start(p.ID, t0)
	must(t, err)
	fail = true
	stopped := Result{ConfirmedBy: "pre_dispatch", Error: "stopped"}
	if err := j.FailUnclaimed(p.ID, stopped, t0); !errors.Is(err, ErrJournalIO) {
		t.Fatalf("fresh sync failure = %v, want journal I/O", err)
	}
	if err := j.FailUnclaimed(p.ID, stopped, t0); !errors.Is(err, ErrJournalUnhealthy) {
		t.Fatalf("later call = %v, want already unhealthy", err)
	}
}

func TestJournalReplaySamplesClockAfterWaiting(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	p := put(t, j, mergeRequest())
	now := t0
	clock := func() time.Time { return now }
	reopened, err := OpenJournalBeforeReplayWaiting(dir, clock, "", nil, func() error {
		now = t0.Add(30 * time.Second)
		// The old instance can still append while setup is waiting on its lock.
		must(t, j.Approve(freeze(t, p, ""), now.Add(-time.Second)))
		return j.Close()
	})
	must(t, err)
	defer reopened.Close()
	f, err := os.Open(filepath.Join(dir, journalName))
	must(t, err)
	defer f.Close()
	r := bufio.NewReader(f)
	for {
		e, _, err := readFrame(r)
		if errors.Is(err, io.EOF) {
			t.Fatal("replay did not expire the approval")
		}
		must(t, err)
		if e.Kind == "expired" {
			if e.At != now.UnixMilli() || e.Reason != "restart_before_start" {
				t.Fatalf("unexpected replay expiry: at=%d reason=%q", e.At, e.Reason)
			}
			break
		}
	}
}

func TestInstanceWaitCannotAcquireAReplacementLock(t *testing.T) {
	dir := scratch(t)
	must(t, PrivateDir(dir))
	held, err := LockInstance(dir)
	must(t, err)
	defer func() { CloseInstance(dir, held) }()
	path := filepath.Join(dir, instanceLockName)
	lock, err := LockOfflineWaiting(dir, func() error {
		if err := os.Rename(path, path+".old"); err != nil {
			return err
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			return err
		}
		err := CloseInstance(dir, held)
		held = nil
		return err
	})
	if lock != nil {
		lock.Close()
	}
	if !errors.Is(err, ErrLocked) {
		t.Fatalf("instance acquisition crossed a lock replacement: %v", err)
	}
}

func TestPrivateFilesAndInstanceLock(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	for _, name := range []string{journalName, "instance.lock"} {
		_, err := CheckPrivate(filepath.Join(dir, name), 0o600)
		must(t, err)
	}
	if _, err := OpenJournal(dir, t0, ""); !errors.Is(err, ErrLocked) {
		t.Fatalf("two writers: %v", err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	must(t, os.Symlink(dir, alias))
	if _, err := OpenJournal(alias, t0, ""); !errors.Is(err, ErrPrivate) {
		t.Fatalf("accepted symlink state directory: %v", err)
	}
	must(t, j.Close())
	path := filepath.Join(dir, journalName)
	must(t, os.Chmod(path, 0o644))
	if _, err := OpenJournal(dir, t0, ""); !errors.Is(err, ErrPrivate) {
		t.Fatalf("accepted nonprivate journal: %v", err)
	}
	must(t, os.Rename(path, path+".old"))
	must(t, os.Symlink(path+".old", path))
	if _, err := OpenJournal(dir, t0, ""); err == nil {
		t.Fatal("accepted symlink journal")
	}
	must(t, os.Remove(path))
	must(t, os.Link(path+".old", path))
	if _, err := OpenJournal(dir, t0, ""); !errors.Is(err, ErrPrivate) {
		t.Fatalf("accepted hardlinked journal: %v", err)
	}
}

func TestReplayDoesNotRevalidateHistoricalParameters(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	r := runRequest()
	r.Params["checkout"] = "Old Name"
	p := Proposal{Request: r, ID: "apr_01m7wyd4m0f858m2ga1850m2ga", Status: "pending", Version: 1,
		Salt: nonce(), ProposedAt: t0, ExpiresAt: t0.Add(Lifetime)}
	var err error
	p.ParamsHash, err = paramsDigest(r.Type, r.Params, p.Salt)
	must(t, err)
	_, err = j.add(p)
	must(t, err)
	must(t, j.Close())
	j = open(t, dir, t0)
	if got := status(t, j, p.ID, t0, "pending"); got.Params["checkout"] != "Old Name" {
		t.Fatal("lost historical parameters")
	}
	if _, err := j.Add(r, PeerLabel{}, t0); err != Invalid("/params/checkout") {
		t.Fatalf("old schema accepted at intake: %v", err)
	}
}

func TestCreateJournalCallsTheSyncHookForTheDirectory(t *testing.T) {
	id := "jrn_01m7wyd4m0f858m2ga1850m2ga"
	hook := func(reject error, saw *bool) func(*os.File) error {
		return func(f *os.File) error {
			info, err := f.Stat()
			must(t, err)
			if !info.IsDir() {
				return nil
			}
			*saw = true
			return reject
		}
	}
	var saw bool
	path := filepath.Join(t.TempDir(), journalName)
	if err := createJournal(path, id, hook(nil, &saw)); err != nil || !saw {
		t.Fatalf("directory hook called=%v: %v", saw, err)
	}
	// File.Sync wraps syscall.Errno. That must not skip unix.Fsync: it is not a unix.Errno, and os.File.Sync
	// would only repeat F_FULLFSYNC.
	saw = false
	wrapped := &os.PathError{Op: "sync", Path: "dir", Err: syscall.EINVAL}
	if err := createJournal(filepath.Join(t.TempDir(), journalName), id, hook(wrapped, &saw)); err != nil || !saw {
		t.Fatalf("File.Sync failure skipped the fsync fallback (called=%v): %v", saw, err)
	}
}

func TestDirectoryFlushReportsTheCallThatReachedDisk(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Open(dir)
	must(t, err)
	defer f.Close()
	how, err := syncParent(f)
	must(t, err)
	switch runtime.GOOS {
	case "darwin":
		if how != flushFull && how != flushSync {
			t.Fatalf("directory flush reported %q", how)
		}
	default:
		if how != flushSync {
			t.Fatalf("directory flush reported %q", how)
		}
	}
	t.Logf("directory flush: %s", how)

	var full, plain int
	how, err = flushDir(f, func(int) error { full++; return nil }, func(int) error { plain++; return os.ErrInvalid })
	if err != nil || how != flushFull || full != 1 || plain != 0 {
		t.Fatalf("supported full flush: %s calls=%d/%d err=%v", how, full, plain, err)
	}
	how, err = flushDir(f, func(int) error { full++; return syscall.EINVAL }, func(int) error { plain++; return nil })
	if err != nil || how != flushSync || plain != 1 {
		t.Fatalf("F_FULLFSYNC failure: %s fsyncs=%d err=%v", how, plain, err)
	}
	if _, err := flushDir(f, func(int) error { return os.ErrClosed }, func(int) error {
		plain++
		return os.ErrInvalid
	}); !errors.Is(err, os.ErrInvalid) || plain != 2 {
		t.Fatalf("failed fsync syscall: %v, fsyncs=%d", err, plain)
	}
}
