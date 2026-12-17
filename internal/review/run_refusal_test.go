package review

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func reviewRun(t *testing.T, j *approval.Journal, peer approval.PeerLabel, checkout string, at time.Time) approval.Proposal {
	t.Helper()
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"checkout": checkout, "prompt": "fixture", "model": "a/b",
	}}, peer, at)
	must(t, err)
	return p
}

const freezeControl = `action="/freeze"`

// A final refusal found by review closes the request: it is not left waiting on a passkey, and no
// page offers an Approve control for it.
func TestFinalRunRefusalClosesRequestWithoutApproveControl(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	j := s.journal.(*approval.Journal)
	gone := reviewRun(t, j, approval.PeerLabel{}, "gone", start)
	later := reviewRun(t, j, approval.PeerLabel{}, "later", start)
	s.actions.Resolve = func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
		if p.ID == gone.ID {
			return approval.Resolved{}, approval.FinalRefusal{Refusal: approval.Refusal{Code: "continue_other_target"}}
		}
		return approval.Resolved{}, approval.Refusal{Code: "continue_running"}
	}
	if !strings.Contains(getPage(t, s, cookie, "/p/"+gone.ID), freezeControl) {
		t.Fatal("a pending run had no review control before its check")
	}
	page := windowForm(t, s, cookie, "/freeze", url.Values{"id": {gone.ID}}, http.StatusConflict)
	assertContains(t, page, "continue_other_target", "Beacon closed this request")
	v, _, err := j.Get(gone.ID, start)
	must(t, err)
	if v.Status != approval.RunRefused || v.TransitionReason != "continue_other_target" || v.Frozen != nil {
		t.Fatalf("review did not close the request as refused: %s %q", v.Status, v.TransitionReason)
	}
	detail := getPage(t, s, cookie, "/p/"+gone.ID)
	assertContains(t, detail, "data-final-refusal", "Approving cannot help")
	if strings.Contains(detail, freezeControl) || strings.Contains(detail, `action="/decline"`) {
		t.Fatal("a refused request kept an approval or decline control")
	}
	home := getPage(t, s, cookie, "/")
	if strings.Contains(home, `class="pending-item" id="row-`+gone.ID+`"`) || !strings.Contains(home, "Refused") {
		t.Fatal("a refused request stayed in Needs you or Incoming did not show it refused")
	}

	// A refusal that a later state can lift leaves the request pending and reviewable.
	windowForm(t, s, cookie, "/freeze", url.Values{"id": {later.ID}}, http.StatusConflict)
	if v, _, err := j.Get(later.ID, start); err != nil || v.Status != "pending" {
		t.Fatalf("a refusal that can change closed the request: %v %v", v.Status, err)
	}
	assertContains(t, getPage(t, s, cookie, "/p/"+later.ID), freezeControl)
}

// The approve-all sheet leaves out a run whose checkout is in use, and closes one it finds refused.
func TestApproveAllSheetLeavesOutBusyAndRefusedRuns(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	j := windowPreview(t, s)
	busy, gone, ready := reviewRun(t, j, approval.PeerLabel{}, "busy", start), reviewRun(t, j, approval.PeerLabel{}, "gone", start), reviewRun(t, j, approval.PeerLabel{}, "ready", start)
	s.actions.Resolve = func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
		if p.ID == gone.ID {
			return approval.Resolved{}, approval.FinalRefusal{Refusal: approval.Refusal{Code: "continue_unknown"}}
		}
		b, err := windowBinding(p)
		r := approval.Resolved{Binding: b, Pin: &fixturePin{}}
		if p.ID == busy.ID {
			r.Busy = &approval.CheckoutBusy{Holder: ready.ID}
		}
		return r, err
	}
	page := windowForm(t, s, cookie, "/window/prepare", nil, http.StatusOK)
	assertContains(t, page, "Checkout in use. Approve it on its own to queue it", "Refused: Beacon could not find the earlier run.", "Approve these 1,")
	if v, _, err := j.Get(gone.ID, start); err != nil || v.Status != approval.RunRefused {
		t.Fatalf("the sheet did not close a refused run: %v %v", v.Status, err)
	}
	if v, _, err := j.Get(busy.ID, start); err != nil || v.Status != "pending" {
		t.Fatalf("the sheet changed a busy run: %v %v", v.Status, err)
	}
}

func coveredRun(t *testing.T, j *approval.Journal, w *approval.OpenWindow, checkout string, at time.Time) approval.Proposal {
	t.Helper()
	return reviewRun(t, j, approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 20, PIDVersion: 2, UniqueID: 3,
		AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{5, 6}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}, checkout, at)
}

func TestRunQueuedAndFinalStatesUnderApproveAll(t *testing.T) {
	at := start
	s, cookie, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	j := windowPreview(t, s)
	opts := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, http.StatusOK))
	postAssertion(t, s, cookie, key, prf, "/window/approve", opts.Nonce, opts.Challenge, http.StatusOK)
	w, err := j.Window(at)
	must(t, err)
	at = at.Add(time.Second)
	busy, final := coveredRun(t, j, w, "busy", at), coveredRun(t, j, w, "final", at)

	// A covered run whose checkout is in use is queued, not waiting on a passkey.
	_, status, err := j.WindowRequest(busy.ID, at)
	must(t, err)
	must(t, j.QueueWindowCheckout(busy.ID, status, "", at))
	v, _, passkey, _, err := j.ActionStatus(busy.ID, at)
	must(t, err)
	if passkey || v.CheckoutWait == nil || v.CheckoutWait.Approved {
		t.Fatalf("a queued covered run waits on a passkey or lost its queued state: %v %+v", passkey, v.CheckoutWait)
	}
	assertContains(t, getPage(t, s, cookie, "/p/"+busy.ID), "Queued: checkout in use", "while approve-all covers it")
	assertContains(t, getPage(t, s, cookie, "/"), "Queued: checkout in use")
	if next, err := j.NextWindowDispatch(at); err != nil || next == busy.ID {
		t.Fatalf("standing dispatch retried a run still queued for its checkout: %q %v", next, err)
	}
	j.CheckoutReleased()
	if next, err := j.NextWindowDispatch(at); err != nil || next != busy.ID {
		t.Fatalf("a released checkout did not requeue the run: %q %v", next, err)
	}

	// A final code recorded by an older build leaves no Approve control once the window ends.
	_, status, err = j.WindowRequest(final.ID, at)
	must(t, err)
	must(t, j.RecordWindowPreflight(final.ID, status, "continue_other_target", false, at))
	must(t, j.EndWindow(w.Sequence, at))
	detail := getPage(t, s, cookie, "/p/"+final.ID)
	assertContains(t, detail, "Refused at the last check", "continue_other_target")
	if strings.Contains(detail, freezeControl) {
		t.Fatal("a run whose last check was final offered an Approve control")
	}
	if strings.Contains(getPage(t, s, cookie, "/p/"+busy.ID), "Queued: checkout in use") {
		t.Fatal("a run stayed queued after the window that covered it ended")
	}
}
