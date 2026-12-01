package review

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func windowPreview(t *testing.T, s *Site) *approval.Journal {
	t.Helper()
	j := s.journal.(*approval.Journal)
	hash, active, err := approval.PasskeyVault(s.state)
	must(t, err)
	if !active || len(hash) != 32 {
		t.Fatal("fixture enrollment missing")
	}
	s.mac = true
	s.SetResolver(windowBinding)
	s.actions.ApproveWindow = func(f []approval.Frozen, cred, challenge, key []byte, pins []io.Closer, g approval.WindowGrant) error {
		if len(key) != 32 || len(pins) != len(f) {
			t.Fatal("invalid held approval")
		}
		return j.ApproveWindow(f, cred, challenge, s.now(), g, nil, approval.WindowGuard{VaultHash: [32]byte(hash), Changed: func() approval.WindowEnd { return "" }})
	}
	return j
}

func windowBinding(p approval.Proposal) (approval.Binding, error) {
	switch p.Type {
	case approval.Post:
		return approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: approval.Object{"workspace": p.Params["workspace"], "channel": p.Params["channel"], "thread_ts": p.Params["thread_ts"]}}, nil
	case approval.Run:
		return approval.Binding{Account: "local:fixture", Destination: approval.Object{"checkout_id": p.Params["checkout"], "branch": "main"}}, nil
	default:
		return approval.Binding{Origin: "https://api.github.com", Account: "github:user:123", Destination: approval.Object{"repository_id": int64(456), "pr": int64(23), "base": "main"}}, nil
	}
}

func windowMerge(t *testing.T, j *approval.Journal) approval.Proposal {
	t.Helper()
	p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "Fixture.", Params: approval.Object{"repo": "acme/fixture", "number": int64(23), "base": "main", "head": strings.Repeat("a", 40), "method": "squash"}}, approval.PeerLabel{}, start)
	must(t, err)
	return p
}

func windowForm(t *testing.T, s *Site, cookie *http.Cookie, path string, values url.Values, status int) string {
	t.Helper()
	if values == nil {
		values = make(url.Values)
	}
	values.Set("csrf", s.sessions.active[cookie.Value].csrf)
	r := s.request("POST", path, strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, status)
	return w.Body.String()
}

func TestApproveAllAssertionIsDistinctAndCanBeEmpty(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	j := windowPreview(t, s)
	s.showWindows = true
	p := windowMerge(t, j)
	plain := freezeNonce(t, s, cookie, p.ID)
	postAssertion(t, s, cookie, key, prf, "/window/approve", plain.Nonce, plain.Challenge, 409)
	batch := ceremonyOptions(t, windowForm(t, s, cookie, "/freeze", url.Values{"id": {p.ID, windowMerge(t, j).ID}}, 200))
	postAssertion(t, s, cookie, key, prf, "/window/approve", batch.Nonce, batch.Challenge, 409)
	page := windowForm(t, s, cookie, "/window/prepare", nil, 200)
	all := ceremonyOptions(t, page)
	postAssertion(t, s, cookie, key, prf, "/approve", all.Nonce, all.Challenge, 409)
	postAssertion(t, s, cookie, key, prf, "/window/approve", all.Nonce, batch.Challenge, 401)
	pending, err := j.Pending(start)
	must(t, err)
	for _, p := range pending {
		must(t, j.Decline(p.ID, "", start))
	}
	page = windowForm(t, s, cookie, "/window/prepare", nil, 200)
	if !strings.Contains(page, "Approve every request from this Mac until") || strings.Contains(page, "Approve these") {
		t.Fatal(page)
	}
	all = ceremonyOptions(t, page)
	s.showWindows = false
	postAssertion(t, s, cookie, key, prf, "/window/approve", all.Nonce, all.Challenge, 404)
	s.showWindows = true
	postAssertion(t, s, cookie, key, prf, "/window/approve", all.Nonce, all.Challenge, 200)
	win, err := j.Window(start)
	must(t, err)
	if win == nil {
		t.Fatal("empty opening did not commit")
	}
	r := s.request("GET", "/", nil)
	r.AddCookie(cookie)
	if page := request(s, r).Body.String(); !strings.Contains(page, "Renew") || !strings.Contains(page, "End now") {
		t.Fatal(page)
	}
	windowForm(t, s, cookie, "/window/end", url.Values{"sequence": {strconv.FormatInt(win.Sequence, 10)}}, 303)
	win, err = j.Window(start)
	must(t, err)
	if win != nil {
		t.Fatal("End now left the window open")
	}
}

func TestApproveAllPrepareExcludesAndBoundsWork(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	j := windowPreview(t, s)
	s.showWindows = true
	run := func(name string) approval.Proposal {
		p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "Fixture.", Params: approval.Object{"checkout": name, "prompt": "fixture", "model": "a/b"}}, approval.PeerLabel{}, start)
		must(t, err)
		return p
	}
	good, duplicate, busy := run("one"), run("one"), run("busy")
	bad := windowMerge(t, j)
	declined := windowMerge(t, j)
	for range approval.ApproveAllLimit - 5 {
		windowMerge(t, j)
	}
	over := windowMerge(t, j)
	var once sync.Once
	var arrival approval.Proposal
	var pins []*fixturePin
	var mu sync.Mutex
	s.actions.Resolve = func(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("no per-item deadline")
		}
		once.Do(func() { arrival = windowMerge(t, j) })
		if p.ID == bad.ID {
			return approval.Resolved{}, errors.New("fixture")
		}
		if p.ID == busy.ID {
			return approval.Resolved{}, approval.Refusal{Code: "checkout_busy"}
		}
		if p.ID == declined.ID {
			if err := j.Decline(p.ID, "declined during preparation", start); err != nil {
				t.Error(err)
				return approval.Resolved{}, err
			}
		}
		b, err := windowBinding(p)
		r := approval.Resolved{Binding: b}
		if p.Type == approval.Run {
			pin := &fixturePin{}
			r.Pin = pin
			mu.Lock()
			pins = append(pins, pin)
			mu.Unlock()
		}
		return r, err
	}
	page := windowForm(t, s, cookie, "/window/prepare", nil, 200)
	for _, text := range []string{"Not included", "Another included run uses this checkout", "Checkout busy", "Did not resolve", "Over the approval cap", "Arrived during preparation", declined.ID + "</code></a> — No longer pending", "Approve these 6,", "Cancel"} {
		if !strings.Contains(page, text) {
			t.Fatalf("missing %q: %s", text, page)
		}
	}
	opts := ceremonyOptions(t, page)
	if n := len(s.held[opts.Nonce].items); n != approval.ApproveAllLimit-4 {
		t.Fatalf("held %d items", n)
	}
	postAssertion(t, s, cookie, key, prf, "/window/approve", opts.Nonce, opts.Challenge, 200)
	v, _, err := j.Get(declined.ID, start)
	must(t, err)
	if v.Status != "declined" || v.Version != declined.Version+1 || v.Frozen != nil {
		t.Fatal("approve-all changed the declined request")
	}
	for _, p := range []approval.Proposal{duplicate, busy, bad, over, arrival, windowMerge(t, j), addPost(t, s), run("later")} {
		v, _, err := j.Get(p.ID, start)
		must(t, err)
		if v.Status != "pending" {
			t.Fatalf("%s: %s", p.ID, v.Status)
		}
		if _, err := j.StartAsserted(p.ID, start); err == nil {
			t.Fatal("started without assertion")
		}
	}
	v, _, err = j.Get(good.ID, start)
	must(t, err)
	if v.Status != "approved" || v.Frozen.OriginalModel != "" {
		t.Fatal("run was not individually approved unchanged")
	}
	for _, p := range pins {
		if p.closed != 1 {
			t.Fatalf("closed pin %d times", p.closed)
		}
	}
}

func TestApproveAllSwitchOffAndNonMac(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	windowPreview(t, s)
	for _, tc := range []struct{ show, mac bool }{{false, true}, {true, false}} {
		s.showWindows, s.mac = tc.show, tc.mac
		r := s.request("GET", "/", nil)
		r.AddCookie(cookie)
		if page := request(s, r).Body.String(); strings.Contains(page, "approve-all") {
			t.Fatal(page)
		}
		for _, path := range []string{"/window/prepare", "/window/approve", "/window/cancel", "/window/end"} {
			windowForm(t, s, cookie, path, nil, 404)
		}
	}
}
