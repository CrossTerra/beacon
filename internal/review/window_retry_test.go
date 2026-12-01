package review

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestWindowRetryRequiresAssertionForCurrentWindow(t *testing.T) {
	at := start
	s, openCookie, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	j := windowPreview(t, s)
	opener, stale := softSignIn(t, s, key), softSignIn(t, s, key)
	var queued []string
	s.actions.RetryWindow = func(id string) { queued = append(queued, id) }
	openWindow := func(cookie *http.Cookie) *approval.OpenWindow {
		t.Helper()
		opts := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, http.StatusOK))
		postAssertion(t, s, cookie, key, prf, "/window/approve", opts.Nonce, opts.Challenge, http.StatusOK)
		w, err := j.Window(at)
		must(t, err)
		if w == nil {
			t.Fatal("no open window")
		}
		return w
	}
	covered := func(w *approval.OpenWindow) approval.Proposal {
		t.Helper()
		p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: approval.Object{
			"checkout": "one", "prompt": "fixture", "model": "a/b",
		}}, approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 20, PIDVersion: 2, UniqueID: 3,
			AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{5, 6}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}, at)
		must(t, err)
		return p
	}
	at = at.Add(time.Minute)
	w := openWindow(opener)
	p := covered(w)
	form := url.Values{"id": {p.ID}}
	refused := func(cookie *http.Cookie) {
		t.Helper()
		before := len(queued)
		page := windowForm(t, s, cookie, "/window/retry", form, http.StatusForbidden)
		for _, page := range []string{page, getPage(t, s, cookie, "/p/"+p.ID), getPage(t, s, cookie, "/")} {
			assertContains(t, page, windowRetryRefusal)
			if strings.Contains(page, `action="/window/retry"`) {
				t.Fatal("ineligible browser offered retry")
			}
		}
		v, _, err := j.Get(p.ID, at)
		must(t, err)
		if len(queued) != before || v.Status != "pending" {
			t.Fatal("refusal queued or changed the request")
		}
	}
	accepted := func(cookie *http.Cookie) {
		t.Helper()
		before := len(queued)
		windowForm(t, s, cookie, "/window/retry", form, http.StatusSeeOther)
		if len(queued) != before+1 || queued[before] != p.ID {
			t.Fatal("eligible retry did not reach the original proposal")
		}
	}
	refused(stale)
	refused(openCookie)
	accepted(opener)

	// Restart the browser-handler store against the same live journal to
	// isolate persistence. An actual service restart closes the window.
	next := restartReview(s)
	next.mac = true
	s = next
	refused(stale)
	refused(openCookie)
	accepted(opener)
	fresh := softSignIn(t, s, key)
	accepted(fresh)
	refused(stale) // signing in made a different cookie

	individual := addPost(t, s)
	opts := freezeNonce(t, s, stale, individual.ID)
	postAssertion(t, s, stale, key, prf, "/approve", opts.Nonce, opts.Challenge, http.StatusOK)
	accepted(stale)

	// Renew at exactly the same wall time. Old assertions can tie the new
	// opening timestamp, but cannot act for a different window sequence.
	newWindow := openWindow(opener)
	if newWindow.Sequence <= w.Sequence || !newWindow.OpenedAt.Equal(w.OpenedAt) {
		t.Fatal("fixture did not replace the window at the same time")
	}
	p = covered(newWindow)
	form = url.Values{"id": {p.ID}}
	refused(stale)
	refused(fresh)
	accepted(opener)
	windowForm(t, s, stale, "/window/end", url.Values{"sequence": {strconv.FormatInt(newWindow.Sequence, 10)}}, http.StatusSeeOther)
	windowForm(t, s, opener, "/window/retry", form, http.StatusNotFound)

	// Reopen the service journal too. The next window is a new generation;
	// the existing cookies and their derived form tokens still work.
	must(t, j.Close())
	j, err := approval.OpenJournal(s.state, at, "")
	must(t, err)
	t.Cleanup(func() { must(t, j.Close()) })
	next = New(s.origin, j, s.now)
	next.SetState(s.state)
	windowPreview(t, next)
	next.actions.RetryWindow = s.actions.RetryWindow
	s = next
	newWindow = openWindow(opener)
	p = covered(newWindow)
	form = url.Values{"id": {p.ID}}
	refused(stale)
	accepted(opener)
	windowForm(t, s, openCookie, "/window/end", url.Values{"sequence": {strconv.FormatInt(newWindow.Sequence, 10)}}, http.StatusSeeOther)
}
