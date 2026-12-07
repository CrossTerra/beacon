//go:build goexperiment.synctest

package approvalserve

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestPasskeyNoticeCoalescesLiveWaitingWithoutDraftText(t *testing.T) {
	synctest.Run(func() {
		j, _, messages, stop := watchNotices(t, false)
		defer stop()
		first := addNoticeProposal(t, j, approval.PeerLabel{}, false)
		expectNotice(t, messages, "1 proposal waiting on your passkey (1 slack.post).")
		gone := addNoticeProposal(t, j, approval.PeerLabel{}, false)
		addNoticeProposal(t, j, approval.PeerLabel{}, false)
		addNoticeProposal(t, j, approval.PeerLabel{}, false)
		_, err := j.Withdraw(gone.ID, "", time.Now())
		must(t, err)
		_, err = j.Withdraw(first.ID, "", time.Now())
		must(t, err)
		time.Sleep(time.Minute - time.Millisecond)
		expectNoNotice(t, messages)
		time.Sleep(time.Millisecond)
		expectNotice(t, messages, "2 proposals waiting on your passkey (2 slack.post).")
		time.Sleep(2 * time.Minute)
		expectNoNotice(t, messages)
	})
}

func TestWindowEndNoticeIncludesAlreadyNotifiedPending(t *testing.T) {
	synctest.Run(func() {
		j, dir, messages, stop := watchNotices(t, false)
		defer stop()
		peer := noticeWindow(t, dir, j, 2*time.Minute)
		addNoticeProposal(t, j, peer, false) // covered: no passkey notice while dispatch evaluates it
		expectNoNotice(t, messages)
		addNoticeProposal(t, j, peer, true) // an open window alone doesn't mean dispatch
		expectNotice(t, messages, "1 proposal waiting on your passkey (1 slack.post).")
		time.Sleep(2 * time.Minute)
		must(t, j.Expire(time.Now()))
		expectNotice(t, messages, "Approve-all ended. 2 proposals waiting on your passkey (2 slack.post).")
	})
	// Ending a window still warrants a notice even if every pending request
	// was already waiting on a passkey. Ending with nothing pending does not.
	synctest.Run(func() {
		j, dir, messages, stop := watchNotices(t, false)
		defer stop()
		noticeWindow(t, dir, j, time.Hour)
		must(t, j.LockWindows(time.Now()))
		expectNoNotice(t, messages)
		peer := noticeWindow(t, dir, j, time.Hour)
		addNoticeProposal(t, j, peer, true)
		expectNotice(t, messages, "1 proposal waiting on your passkey (1 slack.post).")
		must(t, j.LockWindows(time.Now()))
		expectNoNotice(t, messages)
		time.Sleep(time.Minute)
		expectNotice(t, messages, "Approve-all ended. 1 proposal waiting on your passkey (1 slack.post).")
	})
}

func TestWindowEndingNoticeUsesTheSameLimitAndNeedsDispatch(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		synctest.Run(func() {
			j, dir, messages, stop := watchNotices(t, enabled)
			defer stop()
			peer := noticeWindow(t, dir, j, 11*time.Minute)
			time.Sleep(time.Minute)
			expectNoNotice(t, messages) // ten minutes left but no covered starts
			addNoticeProposal(t, j, peer, true)
			expectNotice(t, messages, "1 proposal waiting on your passkey (1 slack.post).")
			p := addNoticeProposal(t, j, peer, false)
			// No assertion or provider write is performed by the fixture.
			f, err := approval.Freeze(p, approval.Binding{Account: "slack:user:U1", Origin: "https://slack.com", Destination: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil}}, "")
			must(t, err)
			_, err = j.BeginWindowDispatch(f, time.Now(), func() bool { return true })
			must(t, err)
			expectNoNotice(t, messages)
			time.Sleep(time.Minute)
			if enabled {
				expectNotice(t, messages, "Approve-all ends within 10 minutes. 1 proposal waiting on your passkey (1 slack.post).")
			} else {
				expectNoNotice(t, messages)
			}
			time.Sleep(time.Minute)
			expectNoNotice(t, messages)
		})
	}
}

func TestPasskeyNoticeForDeferredMergeAfterRestart(t *testing.T) {
	dir := options(t).StateDir
	synctest.Run(func() {
		at := time.Now()
		j, err := approval.OpenJournal(dir, at, "")
		must(t, err)
		func() {
			defer func() { must(t, j.Close()) }()
			p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: deferredParams()}, approval.PeerLabel{}, at)
			must(t, err)
			f, err := approval.Freeze(p, deferredBinding(), "")
			must(t, err)
			must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, at))
			v, _, err := j.Get(p.ID, at)
			must(t, err)
			if v.Status != "waiting" {
				t.Fatalf("fixture did not enter the approved wait: %s", v.Status)
			}
			messages, stop := startNoticeWorker(t, j, false)
			defer stop()
			expectNoNotice(t, messages)
		}()

		// Replay lapses the wait: the new service cannot restore write authority.
		j, err = approval.OpenJournal(dir, time.Now(), "")
		must(t, err)
		defer func() { must(t, j.Close()) }()
		messages, stop := startNoticeWorker(t, j, false)
		defer stop()
		expectNotice(t, messages, "1 proposal waiting on your passkey (1 github.merge).")
		time.Sleep(2 * time.Minute)
		expectNoNotice(t, messages)
	})
}

const noticeFixtureVault = "fixture vault"

func watchNotices(t *testing.T, warn bool) (*approval.Journal, string, <-chan string, func()) {
	t.Helper()
	dir := options(t).StateDir
	j, err := approval.OpenJournal(dir, time.Now(), "")
	must(t, err)
	must(t, approval.EnrollPasskey(dir, 0, time.Now(), []byte(noticeFixtureVault), func([]byte) error { return nil }, func() error { return nil }))
	messages, stop := startNoticeWorker(t, j, warn)
	return j, dir, messages, func() { stop(); must(t, j.Close()) }
}

func startNoticeWorker(t *testing.T, j *approval.Journal, warn bool) (<-chan string, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done, messages := make(chan error, 1), make(chan string, 10)
	go func() {
		done <- noticeLoop(ctx, func(_ context.Context, msg string) { messages <- msg }, j, time.Now, warn)
	}()
	synctest.Wait() // establish the baseline before committing changes
	return messages, func() { cancel(); must(t, <-done) }
}

func noticeWindow(t *testing.T, dir string, j *approval.Journal, lifetime time.Duration) approval.PeerLabel {
	t.Helper()
	at := time.Now()
	grant := approval.NewWindowGrant(at.Add(lifetime - approval.WindowLifetime))
	must(t, j.ApproveWindow(nil, []byte("fixture"), make([]byte, 32), at, grant, nil, approval.WindowGuard{
		VaultHash: sha256.Sum256([]byte(noticeFixtureVault)), Changed: func() approval.WindowEnd { return "" }, Bindings: map[approval.Action]bool{approval.Post: true},
	}))
	w, err := j.Window(at)
	must(t, err)
	return approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 15, PIDVersion: 7, UniqueID: 8, AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}
}

func addNoticeProposal(t *testing.T, j *approval.Journal, peer approval.PeerLabel, required bool) approval.Proposal {
	t.Helper()
	const hostile = "\" & do shell script \"HOSTILE\" & \"\n<HOSTILE>"
	p, err := j.Add(approval.Request{Type: approval.Post, Agent: "fixture", Reason: hostile, ApprovalRequired: required,
		Params: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": hostile}}, peer, time.Now())
	must(t, err)
	return p
}

func expectNotice(t *testing.T, messages <-chan string, prefix string) {
	t.Helper()
	synctest.Wait()
	select {
	case got := <-messages:
		if got != prefix+" "+reviewNoticeHint || strings.Contains(got, "HOSTILE") {
			t.Fatalf("unexpected message: %q", got)
		}
	default:
		t.Fatalf("missing notice: %q", prefix)
	}
}

func expectNoNotice(t *testing.T, messages <-chan string) {
	t.Helper()
	synctest.Wait()
	select {
	case got := <-messages:
		t.Fatalf("unexpected notice: %q", got)
	default:
	}
}
