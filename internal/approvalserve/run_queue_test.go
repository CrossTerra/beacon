package approvalserve

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

type queuedRunFixture struct {
	stubHandler
	reserve func(*supervisor.Directory) (func(), error)
}

func (h queuedRunFixture) Reserve(_ *approval.Frozen, pin *supervisor.Directory) (func(), error) {
	return h.reserve(pin)
}

func TestQueuedRunSurvivesClockStepBeforeStart(t *testing.T) {
	for _, expired := range []bool{false, true} {
		name := "starts within original window"
		if expired {
			name = "expires without starting"
		}
		t.Run(name, func(t *testing.T) {
			at := proposedAt
			now := func() time.Time { return at }
			j, err := approval.OpenJournal(options(t).StateDir, at, "")
			must(t, err)
			defer j.Close()
			pin, err := supervisor.PinDirectory(t.TempDir())
			must(t, err)
			defer pin.Close()

			p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: approval.Object{
				"checkout": "repo", "model": "test/one", "prompt": "fixture",
			}}, approval.PeerLabel{}, at)
			must(t, err)
			f, err := approval.Freeze(p, approval.Binding{Account: "local:fixture", Destination: approval.Object{
				"checkout_id": "vol:1/inode:2", "branch": "main",
			}}, "")
			must(t, err)
			must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, at))
			must(t, j.QueueApprovedRun(p.ID, "", at))

			reserves, releases, starts := 0, 0, 0
			h := queuedRunFixture{
				reserve: func(reviewed *supervisor.Directory) (func(), error) {
					if reviewed != pin || !reviewed.MatchesPath() {
						t.Fatal("the queue lost the reviewed checkout pin")
					}
					reserves++
					if reserves == 1 {
						// Move the clock after selection, just before StartAsserted samples it.
						at = proposedAt.Add(-time.Second)
					}
					return func() { releases++ }, nil
				},
				stubHandler: stubHandler{run: func(_ context.Context, j *approval.Journal, v approval.View, _ keychain.Secret) error {
					starts++
					_, err := j.ClaimRunDispatch(v.ID, 42, at)
					must(t, err)
					return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply"}, at)
				}},
			}
			d := newDispatcher(t.Context(), j, now, map[approval.Action]actionexec.Handler{approval.Run: h})
			d.enqueue(queuedRun{id: p.ID, frozen: f, pin: pin})
			defer d.closeQueue()

			must(t, d.startQueued())
			v, _, err := j.Get(p.ID, at)
			must(t, err)
			if reserves != 1 || releases != 1 || starts != 0 || v.Status != "approved" || v.CheckoutWait == nil ||
				len(d.queued) != 1 || !pin.MatchesPath() {
				t.Fatal("clock step did not retain the approval and reviewed pin while releasing the checkout claim")
			}
			must(t, d.startQueued())
			if reserves != 1 || starts != 0 {
				t.Fatal("retry reserved or started a checkout while the clock was still before approval")
			}

			at = proposedAt.Add(time.Second)
			wantStatus, wantStarts := "executed", 1
			if expired {
				at = proposedAt.Add(10*time.Minute + time.Millisecond)
				wantStatus, wantStarts = "expired", 0
			}
			must(t, d.startQueued())
			must(t, d.startQueued())
			v, _, err = j.Get(p.ID, at)
			must(t, err)
			if starts != wantStarts || v.Status != wantStatus || len(d.queued) != 0 || reserves != releases || pin.MatchesPath() {
				t.Fatalf("after clock recovery: status=%s starts=%d reserves=%d releases=%d queued=%d", v.Status, starts, reserves, releases, len(d.queued))
			}
			if expired && v.TransitionReason != approval.StartWindowPassed {
				t.Fatalf("expiry reason: %q", v.TransitionReason)
			}
		})
	}
}

func actionStatus(t *testing.T, dir, id string) approval.Object {
	t.Helper()
	wire, err := actsocket.Call(t.Context(), dir, approval.Object{"op": "action-status", "id": id}, 0)
	must(t, err)
	answer, err := approval.ParseObject(wire)
	must(t, err)
	return answer
}

// An approved run whose checkout is in use is queued, not left waiting on a passkey, and starts
// once the run holding the checkout is cleaned up.
func TestServeQueuedRunStartsWhenCheckoutIsReleased(t *testing.T) {
	t.Parallel()
	opts, a, _ := runOptions(t)
	key, prf := registerFixturePasskey(t, opts.StateDir)
	web, _ := signInBrowser(t, opts)
	first := proposeRun(t, opts.StateDir, "a", "first run")
	web.runCSRF(first)
	web.request(http.MethodPost, "/approve", web.form(key, prf, web.freezeRun(first, "", 200)), 200)
	waitInvocation(t, a)

	queued := proposeRun(t, opts.StateDir, "alias", "queued run") // the same directory under another name
	web.runCSRF(queued)
	page := web.freezeRun(queued, "", 200)
	if !strings.Contains(page, "Checkout in use by "+first.Runner) || !strings.Contains(page, "starts when the checkout is free") {
		t.Fatalf("the review did not say approving queues the run: %s", page)
	}
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	answer := actionStatus(t, opts.StateDir, queued.ID)
	if answer["status"] != "approved" || answer["waiting_on"] != "checkout" || answer["checkout_holder"] != first.Runner || answer["review_url"] != nil {
		t.Fatalf("a queued run's status: %v", answer)
	}
	_, detail := web.request(http.MethodGet, "/p/"+queued.ID, nil, 200)
	for _, want := range []string{"Queued: checkout in use by", first.Runner, "Approved. Beacon starts this run when the checkout is free, within the ten-minute start window", "Cancel queued run"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail page missing %q", want)
		}
	}
	// The queued run must not start until the holder releases the checkout.
	time.Sleep(2500 * time.Millisecond)
	if call := waitInvocation(t, a); call.Prompt != "first run" {
		t.Fatal("the queued run started while its checkout was in use")
	}
	must(t, os.Remove(filepath.Join(a, "invocation")))
	must(t, os.WriteFile(filepath.Join(a, "finish"), nil, 0o600))
	if call := waitInvocation(t, a); call.Prompt != "queued run" {
		t.Fatalf("the queued run did not start once the checkout was free: %+v", call)
	}
	web.waitFor(queued.ID, "runner_closed")
	if answer := actionStatus(t, opts.StateDir, queued.ID); answer["status"] != "executed" || answer["waiting_on"] != nil {
		t.Fatalf("a started run still reports its queue: %v", answer)
	}
}

func TestServeRequiresQueueNoticeAndExpiresQueuedApproval(t *testing.T) {
	t.Parallel()
	opts, a, _ := runOptions(t)
	var afterWindow atomic.Bool
	opts.Now = func() time.Time {
		if afterWindow.Load() {
			return proposedAt.Add(10*time.Minute + time.Second)
		}
		return proposedAt
	}
	key, prf := registerFixturePasskey(t, opts.StateDir)
	web, _ := signInBrowser(t, opts)
	other := openBrowser(t, opts, web.address)
	queued := proposeRun(t, opts.StateDir, "alias", "queued run")
	web.runCSRF(queued)
	freeReview := web.freezeRun(queued, "", 200)
	const notice = "If you approve, this run queues"
	if strings.Contains(freeReview, notice) {
		t.Fatal("review offered to queue a run on a free checkout")
	}
	first := proposeRun(t, opts.StateDir, "a", "first run")
	other.runCSRF(first)
	other.request(http.MethodPost, "/approve", other.form(key, prf, other.freezeRun(first, "", 200)), 200)
	waitInvocation(t, a)
	form := web.form(key, prf, freeReview)
	form.Set("queue_if_busy", "true") // consent cannot come from the submission
	_, page := web.request(http.MethodPost, "/approve", form, 409)
	if !strings.Contains(page, "checkout_busy") || !strings.Contains(page, "Nothing was approved") || !strings.Contains(page, "Start the review again") {
		t.Fatal("approval did not refuse or offer a new review when the checkout became busy")
	}
	if answer := actionStatus(t, opts.StateDir, queued.ID); answer["status"] != "pending" || answer["version"] != int64(1) {
		t.Fatalf("approval without the queue notice changed the proposal: %v", answer)
	}
	page = web.freezeRun(queued, "", 200)
	if !strings.Contains(page, notice) || !strings.Contains(page, "ten-minute start window") {
		t.Fatal("new review did not show the queue notice and limit")
	}
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	if answer := actionStatus(t, opts.StateDir, queued.ID); answer["status"] != "approved" || answer["waiting_on"] != "checkout" {
		t.Fatalf("approval with the queue notice did not queue the run: %v", answer)
	}
	must(t, os.Remove(filepath.Join(a, "invocation")))
	afterWindow.Store(true)
	must(t, os.WriteFile(filepath.Join(a, "finish"), nil, 0o600))
	web.waitFor(first.ID, "runner_closed")
	web.waitFor(queued.ID, "ask the proposer for a fresh proposal and approve it in a new review")
	if answer := actionStatus(t, opts.StateDir, queued.ID); answer["status"] != "expired" || answer["reason"] != approval.StartWindowPassed || answer["waiting_on"] != nil {
		t.Fatalf("queued run after the start window: %v", answer)
	}
	web.request(http.MethodPost, "/freeze", url.Values{"csrf": {web.csrf}, "id": {queued.ID}}, 409)
	if _, err := os.Stat(filepath.Join(opts.StateDir, "runs", queued.Runner)); !os.IsNotExist(err) {
		t.Fatalf("expired run reached launch: %v", err)
	}
}

func TestServeCancelsAQueuedRunBeforeItStarts(t *testing.T) {
	t.Parallel()
	opts, a, _ := runOptions(t)
	key, prf := registerFixturePasskey(t, opts.StateDir)
	web, _ := signInBrowser(t, opts)
	first := proposeRun(t, opts.StateDir, "a", "first run")
	web.runCSRF(first)
	web.request(http.MethodPost, "/approve", web.form(key, prf, web.freezeRun(first, "", 200)), 200)
	waitInvocation(t, a)
	queued := proposeRun(t, opts.StateDir, "alias", "queued run")
	web.runCSRF(queued)
	web.request(http.MethodPost, "/approve", web.form(key, prf, web.freezeRun(queued, "", 200)), 200)
	web.runCSRF(queued)
	web.request(http.MethodPost, "/decline", map[string][]string{"csrf": {web.csrf}, "id": {queued.ID}, "version": {"2"}}, http.StatusSeeOther)
	if answer := actionStatus(t, opts.StateDir, queued.ID); answer["status"] != "expired" || answer["waiting_on"] != nil {
		t.Fatalf("cancelled queued run: %v", answer)
	}
	web.waitFor(queued.ID, "You cancelled this run while it was queued")
	must(t, os.Remove(filepath.Join(a, "invocation")))
	must(t, os.WriteFile(filepath.Join(a, "finish"), nil, 0o600))
	web.waitFor(first.ID, "runner_closed")
	time.Sleep(2500 * time.Millisecond) // past the queue's next pass
	if _, err := os.Stat(filepath.Join(a, "invocation")); err == nil {
		t.Fatal("a cancelled queued run started")
	}
}

// A continuation whose checkout was replaced after the earlier run cannot be approved. Review closes
// it as refused, and the refusal is delivered to Signal like other terminal outcomes.
func TestServeRefusedRunIsClosedAndDelivered(t *testing.T) {
	t.Parallel()
	opts, a, _ := runOptions(t)
	enableRunContinuation(t, opts.StateDir)
	posts := make(chan approval.Object, 16)
	opts.ConnectRecords = func(context.Context) (approval.SignalIdentity, approval.RecordTransport, error) {
		return approval.SignalIdentity{Person: "act_01m6a6ft00e40r2081040g2081", Handle: "fixture"}, recordsFunc(func(_ context.Context, body []byte) approval.RecordAnswer {
			record, err := approval.ParseObject(body)
			if err != nil {
				t.Error(err)
				return approval.RecordAnswer{Stopped: "invalid"}
			}
			posts <- record
			return approval.RecordAnswer{EventID: "evt_01m6a6ft00e40r2081040g2081"}
		}), nil
	}
	key, prf := registerFixturePasskey(t, opts.StateDir)
	web, _ := signInBrowser(t, opts)
	first := proposeRun(t, opts.StateDir, "a", "first run")
	web.runCSRF(first)
	web.request(http.MethodPost, "/approve", web.form(key, prf, web.freezeRun(first, "", 200)), 200)
	waitInvocation(t, a)
	must(t, os.WriteFile(filepath.Join(a, "finish"), nil, 0o600))
	web.waitFor(first.ID, "runner_closed")
	next := proposeContinuation(t, opts.StateDir, "a", "", first.Runner) // intake cannot see directory identity
	must(t, os.Rename(a, a+"-old"))
	must(t, os.MkdirAll(filepath.Join(a, ".git"), 0o700))
	must(t, os.WriteFile(filepath.Join(a, ".git", "HEAD"), []byte("ref: refs/heads/fixture\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(a, "state"), []byte(opts.StateDir), 0o600))
	web.runCSRF(next)
	if page := web.freezeRun(next, "", 409); !strings.Contains(page, "continue_other_target") || !strings.Contains(page, "Beacon closed this request") {
		t.Fatalf("review did not close the request: %s", page)
	}
	answer := actionStatus(t, opts.StateDir, next.ID)
	if answer["status"] != approval.RunRefused || answer["refusal"] != "continue_other_target" || answer["waiting_on"] != nil || answer["review_url"] != nil {
		t.Fatalf("refused status: %v", answer)
	}
	_, detail := web.request(http.MethodGet, "/p/"+next.ID, nil, 200)
	if !strings.Contains(detail, "Approving cannot help") || strings.Contains(detail, `action="/freeze"`) {
		t.Fatal("a refused request kept an Approve control")
	}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case record := <-posts:
			m := record["metadata"].(approval.Object)
			if m["proposal"] == next.ID && record["type"] == "app.action.declined" {
				if m["reason"] != "continue_other_target" || record["subject"] != "agent-run:fixture:"+strings.TrimPrefix(next.Runner, "run_") {
					t.Fatalf("refusal record: %v", record)
				}
				return
			}
		case <-deadline:
			t.Fatal("the refusal was not delivered")
		}
	}
}
