package approvalserve

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"golang.org/x/sys/unix"
)

var proposedAt = time.Unix(1_800_000_000, 0).UTC()

func options(t *testing.T) Options {
	t.Helper()
	dir, err := os.MkdirTemp("", "bsv-") // leave room for run/act.sock on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	origin, err := approval.ParseOrigin(approval.LocalOrigin, "")
	if err != nil {
		t.Fatal(err)
	}
	return Options{StateDir: dir, Origin: origin, Now: func() time.Time { return proposedAt },
		ListenReview: func() ([]net.Listener, error) {
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			return []net.Listener{l}, nil
		}}
}

func fixtureProposal(t *testing.T, j *approval.Journal) approval.Proposal {
	t.Helper()
	p, err := j.Add(approval.Request{Type: approval.Post, Agent: "fixture", Reason: "Fixture draft.",
		Params: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "Synthetic message."}},
		approval.PeerLabel{}, proposedAt)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func start(t *testing.T, opts Options) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, opts) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("service did not stop")
		}
	})
	t.Cleanup(stop)
	return stop
}

type recordsFunc func(context.Context, []byte) approval.RecordAnswer

func (f recordsFunc) PostRecord(ctx context.Context, body []byte) approval.RecordAnswer {
	return f(ctx, body)
}

func TestInvalidWindowLimitRefusedBeforeServing(t *testing.T) {
	opts := options(t)
	opts.ListenReview = func() ([]net.Listener, error) {
		t.Fatal("attempted to listen with an invalid window cap")
		return nil, nil
	}
	must(t, os.WriteFile(filepath.Join(opts.StateDir, "action-providers.json"), []byte(`{"window_starts_per_hour":201}`), 0o600))
	if err := Run(t.Context(), opts); err == nil || err.Error() != "invalid action-providers.json" {
		t.Fatalf("expected settings error, got %v", err)
	}
}

func TestServiceJournalCloseGatesUnlockOnReaperDone(t *testing.T) {
	for _, reaped := range []bool{false, true} {
		name := "still running"
		if reaped {
			name = "waited for"
		}
		t.Run(name, func(t *testing.T) {
			opts := options(t)
			done := make(chan struct{})
			fd := -1
			t.Cleanup(func() {
				if fd != -1 {
					must(t, unix.Close(fd))
				}
			})
			j, err := approval.OpenJournalBeforeReplay(opts.StateDir, opts.Now(), "", func(lock *approval.InstanceLock) (func() error, error) {
				err := lock.StartReaper(done, func(f *os.File) error {
					var err error
					fd, err = unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
					return err
				})
				return nil, err // no subprocess; the duplicate and done channel model its handoff
			})
			must(t, err)
			defer j.Close()
			if reaped {
				close(done) // keep the duplicate to model an incidental pre-exec fork copy
			}
			must(t, j.Close())
			reopen := func(want error) {
				t.Helper()
				next, err := approval.OpenJournal(opts.StateDir, opts.Now(), "")
				if next != nil {
					must(t, next.Close())
				}
				if !errors.Is(err, want) {
					t.Fatalf("second open: got %v, want %v", err, want)
				}
			}
			if !reaped {
				reopen(approval.ErrLocked)
				must(t, unix.Close(fd)) // this copy is the still-running reaper's descriptor
				fd = -1
				close(done)
			}
			reopen(nil)
		})
	}
}

func TestTwoServicesKeepSeparateState(t *testing.T) {
	t.Parallel()
	a, b := options(t), options(t)
	var advanced atomic.Bool
	a.Now = func() time.Time {
		if advanced.Load() {
			return proposedAt.Add(approval.Lifetime)
		}
		return proposedAt
	}
	b.Now = func() time.Time { return proposedAt.Add(-time.Minute) }
	notices := func(opts *Options) <-chan string {
		out := make(chan string, 1)
		opts.NotifyApprovals = func(ctx context.Context, text string) {
			select {
			case out <- text:
			case <-ctx.Done():
			}
		}
		return out
	}
	aNotices, bNotices := notices(&a), notices(&b)
	_, stopA := signInBrowser(t, a)
	_, stopB := signInBrowser(t, b)
	defer stopB()
	defer stopA()
	assertLocked := func(dir string) {
		t.Helper()
		lock, err := approval.LockInstance(dir)
		if lock != nil {
			must(t, approval.CloseInstance(dir, lock))
		}
		if !errors.Is(err, approval.ErrLocked) {
			t.Fatalf("live service lost its instance lock: %v", err)
		}
	}
	assertLocked(a.StateDir)
	assertLocked(b.StateDir)
	if runtime.GOOS == "darwin" {
		left, err := approval.CheckPrivate(filepath.Join(a.StateDir, "window-coalitions.json"), 0o600)
		must(t, err)
		right, err := approval.CheckPrivate(filepath.Join(b.StateDir, "window-coalitions.json"), 0o600)
		must(t, err)
		if os.SameFile(left, right) {
			t.Fatal("services shared coalition history")
		}
	}
	pa := proposeRun(t, a.StateDir, "a", "fixture")
	pb := proposeMerge(t, b.StateDir)
	assertNotice := func(ch <-chan string, want string) {
		t.Helper()
		select {
		case got := <-ch:
			if got != want {
				t.Fatalf("notification from the wrong service: got %q, want %q", got, want)
			}
		case <-time.After(browserWaitTimeout):
			t.Fatal("notification hook did not fire")
		}
	}
	assertNotice(aNotices, "1 proposal waiting on your passkey (1 agent.run). "+reviewNoticeHint)
	assertNotice(bNotices, "1 proposal waiting on your passkey (1 github.merge). "+reviewNoticeHint)
	status := func(dir, id string) any {
		t.Helper()
		wire, err := actsocket.Call(t.Context(), dir, approval.Object{"op": "get", "id": id}, 0)
		must(t, err)
		reply, err := approval.ParseObject(wire)
		must(t, err)
		return reply["status"]
	}
	advanced.Store(true)
	if status(a.StateDir, pa.ID) != "expired" || status(b.StateDir, pb) != "pending" {
		t.Fatal("advancing one clock did not expire only its own proposal")
	}
	stopA()
	assertLocked(b.StateDir)
	_, stoppedRestart := signInBrowser(t, a)
	defer stoppedRestart()
	if status(a.StateDir, pa.ID) != "expired" || status(b.StateDir, pb) != "pending" {
		t.Fatal("restarting one service changed the other's proposal")
	}
}

func TestApprovalNoticesOptOutKeepsPendingWork(t *testing.T) {
	opts := options(t)
	must(t, approval.WritePrivate(filepath.Join(opts.StateDir, "action-providers.json"), []byte(`{"approval_notices":false,"window_ending_notice":true}`)))
	notices := make(chan string, 1)
	opts.NotifyApprovals = func(_ context.Context, text string) { notices <- text }
	_, stop := signInBrowser(t, opts)
	defer stop()
	p := proposeRun(t, opts.StateDir, "repo", "fixture")
	wire, err := actsocket.Call(t.Context(), opts.StateDir, approval.Object{"op": "action-status", "id": p.ID}, 0)
	must(t, err)
	reply, err := approval.ParseObject(wire)
	must(t, err)
	if reply["waiting_on"] != "passkey" {
		t.Fatalf("opt-out hid pending work: %v", reply)
	}
	select {
	case msg := <-notices:
		t.Fatalf("opted-out service sent a notice: %s", msg)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestBrowserDeclineReachesTheProposerAndRecordDelivery(t *testing.T) {
	opts := options(t)
	posts := make(chan []byte, 4)
	opts.ConnectRecords = func(context.Context) (approval.SignalIdentity, approval.RecordTransport, error) {
		return approval.SignalIdentity{Person: "act_01m6a6ft00e40r2081040g2081", Handle: "fixture"}, recordsFunc(func(ctx context.Context, body []byte) approval.RecordAnswer {
			select {
			case posts <- bytes.Clone(body):
			case <-ctx.Done():
			}
			return approval.RecordAnswer{EventID: "evt_01m6a6ft00e81840g2081040g2"}
		}), nil
	}
	web, stop := signInBrowser(t, opts) // no passkey enrolled or dispatcher configured
	defer stop()
	next := func(kind, id string) approval.Object {
		t.Helper()
		select {
		case body := <-posts:
			r, err := approval.ParseObject(body)
			must(t, err)
			m, _ := r["metadata"].(approval.Object)
			if r["type"] != "app.action."+kind || m["proposal"] != id {
				t.Fatalf("unexpected fixture record: %s", body)
			}
			return r
		case <-time.After(5 * time.Second):
			t.Fatalf("no %s record delivered", kind)
			return nil
		}
	}
	for _, note := range []string{"", "Not this time. 👍"} {
		p := proposeRun(t, opts.StateDir, "a", "fixture")
		next("proposed", p.ID)
		const control = `action="/decline"`
		if page := web.runCSRF(p); !strings.Contains(page, control) || !strings.Contains(page, ">Decline</button>") {
			t.Fatal("pending detail did not offer Decline")
		}
		if _, page := web.request(http.MethodGet, "/", nil, 200); !strings.Contains(page, control) || !strings.Contains(page, `name="from" value="needs-you"`) {
			t.Fatal("expanded row did not offer Decline with the return to Needs you")
		}
		v := url.Values{"id": {p.ID}, "csrf": {web.csrf}, "from": {"needs-you"}}
		if note != "" {
			v.Set("note", note)
		}
		waitCtx, cancelWait := context.WithCancel(t.Context())
		t.Cleanup(cancelWait)
		waiting, waited := make(chan struct{}), make(chan error, 1)
		const declined = `"status":"declined","version":2`
		go func() {
			close(waiting)
			b, err := actsocket.Call(waitCtx, opts.StateDir, approval.Object{"op": "wait", "id": p.ID, "after": 1, "timeout": 30}, 30*time.Second)
			if err == nil && !bytes.Contains(b, []byte(declined)) {
				err = fmt.Errorf("unexpected wait response: %s", b)
			}
			waited <- err
		}()
		<-waiting
		select {
		case err := <-waited:
			t.Fatalf("wait returned before decline: %v", err)
		case <-time.After(50 * time.Millisecond):
			// Give the waiter time to reach the socket before changing the proposal.
		}
		res, _ := web.request(http.MethodPost, "/decline", v, 303)
		select {
		case err := <-waited:
			must(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("decline did not wake the proposer before its wait timeout")
		}
		cancelWait()
		if path := res.Header.Get("Location"); path != "/#needs-you" {
			t.Fatalf("redirected to %q", path)
		}
		if _, page := web.request(http.MethodGet, "/p/"+p.ID, nil, 200); !strings.Contains(page, "declined (version 2)") || strings.Contains(page, control) {
			t.Fatal("declined detail did not show the new state or still offered Decline")
		}
		b, err := actsocket.Call(t.Context(), opts.StateDir, approval.Object{"op": "get", "id": p.ID}, 0)
		must(t, err)
		if !bytes.Contains(b, []byte(declined)) {
			t.Fatalf("proposer get: %s", b)
		}
		r := next("declined", p.ID)
		m, _ := r["metadata"].(approval.Object)
		sealed, _ := r["sealed"].(approval.Object)
		fields, _ := sealed["metadata"].(approval.Object)
		if m["reason"] != "person_declined" || m["note"] != nil || note == "" && r["sealed"] != nil ||
			note != "" && (sealed["level"] != "owner+agents" || fields["note"] != note) {
			t.Fatalf("wrong decline record: %+v", r)
		}
	}
}

func TestResumeDeliveryOverProposalSocket(t *testing.T) {
	opts := options(t)
	j, err := approval.OpenJournal(opts.StateDir, opts.Now(), "")
	must(t, err)
	fixtureProposal(t, j)
	must(t, j.Close())
	var calls atomic.Int32
	attempts := make(chan []byte, 2)
	opts.ConnectRecords = func(context.Context) (approval.SignalIdentity, approval.RecordTransport, error) {
		return approval.SignalIdentity{Person: "act_01m6a6ft00e40r2081040g2081", Handle: "fixture"}, recordsFunc(func(_ context.Context, body []byte) approval.RecordAnswer {
			n := calls.Add(1)
			select {
			case attempts <- bytes.Clone(body):
			default:
				t.Error("unexpected extra delivery attempts")
			}
			if n == 1 {
				return approval.RecordAnswer{Stopped: "conflict:transition", Ambiguous: true}
			}
			return approval.RecordAnswer{EventID: "evt_01m6a6ft00e81840g2081040g2"}
		}), nil
	}
	_, stop := signInBrowser(t, opts)
	next := func() []byte {
		t.Helper()
		select {
		case b := <-attempts:
			return b
		case <-time.After(5 * time.Second):
			t.Fatal("delivery did not send a record")
			return nil
		}
	}
	first := next()
	bad, err := actsocket.Call(t.Context(), opts.StateDir, approval.Object{"op": "resume-delivery", "target": "fixture"}, 0)
	must(t, err)
	if !bytes.Contains(bad, []byte(`"error":"invalid"`)) || calls.Load() != 1 {
		t.Fatal("resume accepted an extra field or delivery retried automatically")
	}
	b, err := actsocket.Call(t.Context(), opts.StateDir, approval.Object{"op": "resume-delivery"}, 0)
	must(t, err)
	if string(b) != `{"queued":true}` || !bytes.Equal(next(), first) {
		t.Fatal("resume did not replay the exact pending bytes")
	}
	stop()
}

func TestServiceResumesInterruptedRecordAndDeliversExpiryWithoutARead(t *testing.T) {
	t.Parallel() // its isolated service can wait for the sweep alongside other tests
	opts := options(t)
	var advance atomic.Bool
	opts.Now = func() time.Time {
		if advance.Load() {
			return proposedAt.Add(approval.Lifetime)
		}
		return proposedAt
	}
	j, err := approval.OpenJournal(opts.StateDir, proposedAt, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { j.Close() })
	p, journalID := fixtureProposal(t, j), j.ID()
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}

	posts := make(chan []byte, 4)
	var calls atomic.Int32
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", "fixture"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/app-records" || r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("unexpected request to fake Signal")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		n := calls.Add(1)
		select {
		case posts <- b:
		case <-r.Context().Done():
			return
		}
		if n == 1 {
			<-r.Context().Done() // fake stored it, but never answers before shutdown
			return
		}
		if n > 2 {
			w.WriteHeader(http.StatusCreated)
		}
		fmt.Fprintf(w, `{"event_id":"evt_01m6a6ft00e40r2081040g2081","replayed":%t}`, n == 2)
	}))
	t.Cleanup(fake.Close)
	who := approval.SignalIdentity{Person: "act_01m6a6ft00e40r2081040g2081", Handle: "winton"}
	transport, err := approval.NewSignalRecords(fake.URL, func(h http.Header) { h.Set("Authorization", "Bearer fixture") })
	if err != nil {
		t.Fatal(err)
	}
	opts.ConnectRecords = func(context.Context) (approval.SignalIdentity, approval.RecordTransport, error) {
		return who, transport, nil
	}
	expectPost := func(seq, kind string) []byte {
		t.Helper()
		select {
		case b := <-posts:
			r, err := approval.ParseObject(b)
			m, _ := r["metadata"].(approval.Object)
			if err != nil || r["key"] != "beacon:"+journalID+":"+seq || r["type"] != "app.action."+kind ||
				r["subject"] != "signal:actor:"+who.Person || m["proposal"] != p.ID {
				t.Fatalf("unexpected fixture record: %s (%v)", b, err)
			}
			return b
		case <-time.After(5 * time.Second):
			t.Fatalf("no %s record delivered", kind)
			return nil
		}
	}

	stop := start(t, opts)
	first := expectPost("1", "proposed")
	other := opts
	other.ListenReview = func() ([]net.Listener, error) { panic("a second instance must not bind") }
	if err := Run(t.Context(), other); !errors.Is(err, approval.ErrLocked) {
		t.Fatalf("second instance: %v", err)
	}
	stop()
	stop = start(t, opts)
	if replay := expectPost("1", "proposed"); !bytes.Equal(first, replay) {
		t.Fatal("restart changed an ambiguous POST")
	}
	advance.Store(true)
	if b := expectPost("2", "expired"); !bytes.Contains(b, []byte(`"reason":"proposal_expired"`)) {
		t.Fatal("expiry record has wrong reason")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	b, err := actsocket.Call(ctx, opts.StateDir, approval.Object{"op": "wait", "id": p.ID, "after": p.Version, "timeout": 300}, 300*time.Second)
	if err != nil || !strings.Contains(string(b), `"status":"expired","version":2`) {
		t.Fatalf("wait after expiry: %s, %v", b, err)
	}
	stop()
}

func TestExpirySweepNotifiesRegisteredWaiters(t *testing.T) {
	t.Parallel()
	opts := options(t)
	j, err := approval.OpenJournal(opts.StateDir, proposedAt, "")
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	p := fixtureProposal(t, j)
	_, changed, err := j.Get(p.ID, proposedAt)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- expire(ctx, j, func() time.Time { return p.ExpiresAt }) }()
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Error("expiry did not wake a registered waiter")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Use the old time so this read can't expire the proposal itself.
	v, _, err := j.Get(p.ID, proposedAt)
	if err != nil || v.Status != "expired" || v.Version != p.Version+1 {
		t.Fatalf("sweep did not commit expiry: %s, %v", v.Status, err)
	}
}

func TestSocketStartupFailureClosesReviewAndReleasesLock(t *testing.T) {
	opts := options(t)
	run := filepath.Join(opts.StateDir, "run")
	if err := os.Mkdir(run, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(run, "act.sock")
	if err := os.WriteFile(sock, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	opts.ListenReview = func() ([]net.Listener, error) { return []net.Listener{l}, nil }
	if err := Run(t.Context(), opts); !errors.Is(err, approval.ErrPrivate) {
		t.Fatalf("attached to unsafe socket: %v", err)
	}
	if err := l.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("startup left an open review listener: %v", err)
	}
	if b, err := os.ReadFile(sock); err != nil || string(b) != "not a socket" {
		t.Fatalf("startup replaced the refused file: %v", err)
	}
	lock, err := approval.LockInstance(opts.StateDir)
	if err != nil {
		t.Fatal("startup leaked the instance lock:", err)
	}
	approval.CloseInstance(opts.StateDir, lock)
}
