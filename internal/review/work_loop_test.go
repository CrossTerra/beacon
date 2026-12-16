package review

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/opencodeserver"
)

func TestWorkLoopPageStartAndStop(t *testing.T) {
	s, cookie, key, _ := registeredPreview(t)
	j := s.journal.(*approval.Journal)
	view := WorkLoopView{Checkout: "playbook", Model: "anthropic/claude-x", Agent: "work-loop", Wake: 30 * time.Minute}
	var stops int
	var keys [][]byte
	a := s.actions
	a.Supports = func(approval.Action) bool { return true }
	a.Resolve = func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
		return approval.Resolved{Binding: approval.Binding{Account: "darwin:user:fixture", Destination: approval.Object{"checkout_id": "vol:1/inode:2", "branch": "main"}},
			DestinationLabel: "Work loop in playbook · main"}, nil
	}
	a.Approve = func(items []approval.Frozen, cred, batch, k []byte, _ []io.Closer) error {
		keys = append(keys, k)
		return j.ApproveAll(items, cred, batch, start)
	}
	if getStatus(t, s, cookie, "/work-loop") != http.StatusNotFound {
		t.Fatal("the page exists with no work loop configured")
	}
	a.WorkLoop = func() WorkLoopView { return view }
	a.StartWorkLoop = func() (string, error) {
		p, err := j.AddWorkLoop(approval.Object{"checkout": "playbook", "model": "anthropic/claude-x", "agent": "work-loop"}, start)
		return p.ID, err
	}
	a.StopWorkLoop = func() error { stops++; return nil }
	s.SetActions(a)
	page := getPage(t, s, cookie, "/work-loop")
	for _, want := range []string{"Work loop", "Not started", `action="/work-loop/start"`, "every 30 minutes when idle", "work-loop"} {
		assertContains(t, page, want)
	}
	assertContains(t, getPage(t, s, cookie, "/"), `href="/work-loop"`)
	// Start records Beacon's proposal and opens its review; the passkey starts the loop.
	r := s.request("POST", "/work-loop/start", strings.NewReader(url.Values{"csrf": {csrfToken(cookie.Value)}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, http.StatusSeeOther)
	id := strings.TrimPrefix(w.Header().Get("Location"), "/p/")
	if !approval.ValidID(id, "apr") {
		t.Fatalf("redirect %q", w.Header().Get("Location"))
	}
	opts := ceremonyOptions(t, freezePage(t, s, cookie, http.StatusOK, id))
	if opts.Kind != "presence" || opts.Salt != "" {
		t.Fatalf("the work loop's start asks for PRF: %q", opts.Kind)
	}
	postAssertion(t, s, cookie, key, nil, "/approve", opts.Nonce, opts.Challenge, http.StatusOK)
	if v, _, err := j.Get(id, start); err != nil || v.Status != "approved" || len(keys) != 1 || len(keys[0]) != 0 {
		t.Fatalf("after approval: %s keys %v %v", v.Status, keys, err)
	}
	// Running: the transcript shows as untrusted text, newest first, and Stop needs only a session.
	view.State, view.Proposal, view.Started, view.Cost = "working", id, start, 1.5
	view.Entries = []opencodeserver.Entry{
		{At: start, Kind: opencodeserver.ToolCall, Tool: "shell", Text: `{"command":"gh pr list"}`},
		{At: start.Add(time.Second), Kind: opencodeserver.Text, Text: "<script>alert(1)</script> Found two pull requests."},
		{At: start.Add(2 * time.Second), Kind: opencodeserver.Sent, Status: "person", Text: "Fix the flaky test first."},
		{At: start.Add(3 * time.Second), Kind: opencodeserver.Sent, Status: "beacon", Text: "Beacon: proposals you made have ended."},
	}
	page = getPage(t, s, cookie, "/work-loop")
	for _, want := range []string{"<strong>working</strong>", "$1.50", `action="/work-loop/stop"`, "Transcript (untrusted agent output, newest first)",
		"&lt;script&gt;alert(1)&lt;/script&gt; Found two pull requests.", "data-refresh=\"run\"",
		"<strong>You wrote</strong>\n  <pre><bdi>Fix the flaky test first.</bdi></pre>", "<strong>Beacon wrote</strong>\n  <pre><bdi>Beacon: proposals you made have ended.</bdi></pre>"} {
		assertContains(t, page, want)
	}
	if strings.Index(page, "Found two pull requests") > strings.Index(page, "gh pr list") {
		t.Fatal("the transcript is not newest first")
	}
	if strings.Contains(page, "<script>alert(1)") {
		t.Fatal("agent text was not escaped")
	}
	r = s.request("POST", "/work-loop/stop", strings.NewReader(url.Values{"csrf": {csrfToken(cookie.Value)}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	expectStatus(t, request(s, r), http.StatusSeeOther)
	if stops != 1 {
		t.Fatalf("stops %d", stops)
	}
}

func getStatus(t *testing.T, s *Site, cookie *http.Cookie, path string) int {
	t.Helper()
	r := s.request("GET", path, nil)
	r.AddCookie(cookie)
	return request(s, r).Code
}
