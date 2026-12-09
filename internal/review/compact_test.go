package review

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/personal"
)

func TestCompactNeedsYouSources(t *testing.T) {
	s, j := site(t, false, nil)
	cookie := signIn(t, s)
	var available bool
	var inbox approval.PlaybookInbox
	var questions []approval.OpenQuestion
	s.SetPlaybook(Playbook{Inbox: func() (approval.PlaybookInbox, bool) { return inbox, available }})
	s.SetQuestions(func() ([]approval.OpenQuestion, bool) { return questions, available })
	page := getPage(t, s, cookie, "/")
	assertContains(t, page, "Couldn't check: agent questions, playbook drafts and FYIs", "Reload after the next check.")
	assertOutputOmits(t, page, "Nothing needs you.", "Nothing else waiting.", `id="pending-rows"`, `class="home-also"`)
	available = true
	page = getPage(t, s, cookie, "/")
	assertContains(t, page, "Nothing needs you.")
	assertOutputOmits(t, page, `id="pending-rows"`, `class="home-also"`, `id="incoming-heading"`, `id="approve-all"`, "Couldn't check")

	const draft = "evt_01m0000000e008000000000001"
	const question = "evt_01m0000000e008000000000002"
	p := windowMerge(t, j)
	questions = []approval.OpenQuestion{{ID: question, Asker: "Asked by agent", ThreadTitle: "Thread title", OpenedAt: start}}
	inbox = approval.PlaybookInbox{
		Asks: []approval.PlaybookAsk{{ID: draft, Scope: "org", Title: "Proposal text", Proposer: "Proposing agent"}},
		FYIs: []approval.ReleaseFYI{{ID: "evt_01m0000000e008000000000003", Scope: "org", Release: 1, ReleasedAt: start}},
	}
	store := personal.Store{Dir: privateTempDir(t), Binding: personal.Binding{Origin: "https://server.example.test", Handle: "fixture"}}
	err := store.Observe(personal.Restrictions{"gmail:": {}}, func(yield func(string) bool) { yield("gmail:fixture:thread:1") })
	must(t, err)
	s.SetPersonalRestrictions(store)
	page = getPage(t, s, cookie, "/")
	assertContains(t, page, "Needs you · 4", "Nothing else waiting.", "1 unread playbook FYIs", "Playbook draft · org · Proposal text", "Confirm a private prefix · gmail:*")
	assertOutputOmits(t, page, `id="running-heading"`, `id="unknown-heading"`, "Couldn't check")
	if strings.Count(page, `id="pending-rows"`) != 1 || strings.Count(page, "Nothing else waiting.") != 1 {
		t.Fatal("expected one pending list and one quiet line")
	}
	last := 0
	for _, id := range []string{p.ID, draft, question, "restriction-gmail:"} {
		at := strings.Index(page, `id="row-`+id+`"`)
		if at <= last {
			t.Fatalf("row %s missing or out of order", id)
		}
		last = at
	}
}

func TestDraftRowPreviewSharesDetailAndIsLazy(t *testing.T) {
	s, _ := site(t, false, nil)
	cookie := signIn(t, s)
	const id = "evt_01m0000000e008000000000001"
	const other = "evt_01m0000000e008000000000002"
	var reads int
	s.SetPlaybook(Playbook{
		Inbox: func() (approval.PlaybookInbox, bool) {
			return approval.PlaybookInbox{Asks: []approval.PlaybookAsk{{ID: id, Scope: "org", Title: "Summary"}, {ID: other, Scope: "org"}}}, true
		},
		Preview: func(_ context.Context, _ string, _ []string) ([]approval.PlaybookDraft, error) {
			reads++
			return []approval.PlaybookDraft{{ID: id, Scope: "org", RawDiff: "<exact diff>"}, {ID: other, Scope: "org", RawDiff: "other draft body"}}, nil
		},
	})
	home := getPage(t, s, cookie, "/")
	assertContains(t, home, `href="/playbook/org#`+id+`">Open details</a>`)
	assertOutputOmits(t, home, "exact diff", "other draft body")
	if reads != 0 {
		t.Fatal("home read drafts before any row was opened")
	}
	preview := func(cookie *http.Cookie, id string, status int) string {
		r := s.request(http.MethodGet, "/playbook/org?draft="+id, nil)
		r.Header.Set("Beacon-Preview", "draft")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := request(s, r)
		expectStatus(t, w, status)
		return w.Body.String()
	}
	preview(nil, id, http.StatusUnauthorized)
	preview(cookie, "evt_01m0000000e008000000000003", http.StatusNotFound)
	if reads != 0 {
		t.Fatal("draft read on unsigned or unlisted preview")
	}
	full := getPage(t, s, cookie, "/playbook/org")
	fragment := preview(cookie, id, http.StatusOK)
	var want bytes.Buffer
	must(t, pages.ExecuteTemplate(&want, "playbook-draft", approval.PlaybookDraft{ID: id, Scope: "org", RawDiff: "<exact diff>"}))
	assertContains(t, full, want.String(), "other draft body")
	if fragment != `<div data-draft-fragment>`+want.String()+`</div>` {
		t.Fatal("draft fragment differs from detail or includes a sibling")
	}
}

func TestLocalRowPostsUseExistingFullPageReview(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	j := windowPreview(t, s)
	p, decline := windowMerge(t, j), windowMerge(t, j)
	home := getPage(t, s, cookie, "/")
	full := getPage(t, s, cookie, "/p/"+p.ID)
	v, _, err := j.Get(p.ID, start)
	must(t, err)
	r := s.request(http.MethodGet, "/", nil)
	r.AddCookie(cookie)
	sess, err := s.lookupSession(r)
	must(t, err)
	view, err := s.proposalDetail(v, sess, start, false)
	must(t, err)
	var facts bytes.Buffer
	must(t, pages.ExecuteTemplate(&facts, "proposal-facts", view))
	assertContains(t, home, facts.String(), `name="from" value="needs-you"`, "Review and approve")
	assertContains(t, full, facts.String(), "Resolve and review")
	assertOutputOmits(t, full, `name="from"`)
	post := func(path string, form url.Values, status int) (string, string) {
		t.Helper()
		form.Set("csrf", csrfToken(cookie.Value))
		r := s.request(http.MethodPost, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", s.origin.URL())
		r.AddCookie(cookie)
		w := request(s, r)
		expectStatus(t, w, status)
		return w.Body.String(), w.Header().Get("Location")
	}
	_, to := post("/decline", url.Values{"id": {decline.ID}, "from": {"needs-you"}, "note": {"fixture"}}, http.StatusSeeOther)
	if to != "/#needs-you" {
		t.Fatalf("decline went to %q", to)
	}
	page, _ := post("/freeze", url.Values{"id": {p.ID}, "from": {"needs-you"}}, http.StatusOK)
	assertContains(t, page, "Approve these frozen actions", `data-return-to="/#row-`+p.ID+`"`)
	opts := ceremonyOptions(t, page)
	challenge, err := base64.RawURLEncoding.DecodeString(opts.Challenge)
	must(t, err)
	assertion, err := key.Assert(rpID(s.origin.Host()), s.origin.URL(), challenge, false)
	must(t, err)
	enc := base64.RawURLEncoding.EncodeToString
	form := url.Values{"nonce": {opts.Nonce}, "credential_id": {enc(assertion.CredentialID)}, "client_data_json": {enc(assertion.ClientDataJSON)},
		"authenticator_data": {enc(assertion.AuthenticatorData)}, "signature": {enc(assertion.Signature)}, "prf_output": {enc(prf)}}
	_, to = post("/approve", form, http.StatusSeeOther)
	if to != "/#row-"+p.ID {
		t.Fatalf("review went to %q", to)
	}
	assertContains(t, getPage(t, s, cookie, "/"), `id="row-`+p.ID+`"`, "<strong>Approved</strong>")
}

type faultyDetailJournal struct {
	proposals
	unreadable, invalidParams string
}

func (j faultyDetailJournal) Get(id string, at time.Time) (approval.View, <-chan struct{}, error) {
	if id == j.unreadable {
		return approval.View{}, nil, errors.New("private fixture read failure")
	}
	v, updates, err := j.proposals.Get(id, at)
	if id == j.invalidParams && err == nil {
		v.Params = approval.Object{"invalid": make(chan int)}
	}
	return v, updates, err
}

func TestUnreadablePendingDetailsDoNotBreakHome(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	j := windowPreview(t, s)
	unreadable, invalid, good := windowMerge(t, j), windowMerge(t, j), windowMerge(t, j)
	s.journal = faultyDetailJournal{j, unreadable.ID, invalid.ID}
	home := getPage(t, s, cookie, "/")
	assertContains(t, home, "Needs you · 3")
	assertOutputOmits(t, home, "private fixture read failure")
	for _, id := range []string{unreadable.ID, invalid.ID, good.ID} {
		_, section, found := strings.Cut(home, `id="row-`+id+`"`)
		if !found {
			t.Fatalf("missing row %s", id)
		}
		row, _, _ := strings.Cut(section, "\n</li>")
		assertContains(t, row, `href="/p/`+id+`">Open details</a>`)
		if id == good.ID {
			assertContains(t, row, "Review and approve", `form="home-batch"`)
		} else {
			assertContains(t, row, "Preview unavailable.", "Merge")
			assertOutputOmits(t, row, "<form", `form="home-batch"`, "Sign in with your passkey")
		}
	}
}

func TestPendingSort(t *testing.T) {
	earlier := start.Add(-time.Minute)
	later := start.Add(time.Minute)
	for _, c := range [][2]pendingRow{
		{{reapproval: true, expires: later}, {expires: earlier}},
		{{expires: earlier, opened: later}, {expires: start, opened: earlier}},
		{{expires: later}, {opened: earlier}},
		{{opened: earlier}, {opened: later}},
		{{opened: earlier}, {}},
	} {
		if comparePending(c[0], c[1]) >= 0 || comparePending(c[1], c[0]) <= 0 {
			t.Errorf("incorrect pending sort: %+v, %+v", c[0], c[1])
		}
	}
}

func TestPendingActionSummaries(t *testing.T) {
	for _, tc := range []struct {
		kind        approval.Action
		params      approval.Object
		item        approval.IncomingItem
		title, meta string
	}{
		{approval.Merge, approval.Object{"head": strings.Repeat("a", 40), "method": "squash"},
			approval.IncomingItem{Merge: &approval.IncomingMerge{Repo: "owner/repo", Base: "main", Number: 7}},
			"Merge · owner/repo#7", "into main at aaaaaaa · squash"},
		{approval.PRCreate, approval.Object{"repo": "owner/repo", "head": "topic", "base": "main", "title": "Test \u202etitle"},
			approval.IncomingItem{}, "Open a pull request · owner/repo", "topic → main · title (author’s text): Test title"},
		{approval.Post, approval.Object{"thread_ts": "1.000001"}, approval.IncomingItem{
			Slack: &approval.IncomingSlack{Conversation: "#ops", Workspace: "Example"}, Excerpt: "First line\nSecond line"},
			"Post to Slack · #ops (Example)", "in thread · First line"},
		{approval.GmailSend, approval.Object{"subject": "Exam\u202eple", "to": []any{"alice@example.test"}, "bcc": []any{"bob@example.test"}},
			approval.IncomingItem{}, "Send mail · Example", "to 2 recipients (Bcc counted) · from sender@example.test"},
		{approval.Run, approval.Object{"continue": "fixture"}, approval.IncomingItem{
			ProposedCheckout: "sample", ProposedModel: "provider/model", Excerpt: "First line"},
			"Run an agent · sample", "provider/model · continues a run · First line"},
		{approval.Rules, approval.Object{"private": "private data"}, approval.IncomingItem{},
			"Change your rules", "Changes and any widening checked at review"},
	} {
		t.Run(string(tc.kind), func(t *testing.T) {
			item := tc.item
			item.Agent = "fixture agent"
			p := approval.Proposal{Request: approval.Request{Type: tc.kind, Params: tc.params}, Status: "pending", ProposedAt: start}
			if tc.kind == approval.GmailSend {
				p.Gmail = &approval.GmailPlacement{Account: "sender@example.test"}
			}
			got := actionRow(approval.View{Proposal: p}, item, start)
			if got.Title != tc.title || got.Meta != tc.meta+" · requested by fixture agent (claimed)" || got.When.Relative != "just now" {
				t.Fatalf("unexpected summary: %+v", got.Summary())
			}
			var html bytes.Buffer
			must(t, pages.ExecuteTemplate(&html, "row-summary", got.Summary()))
			assertOutputOmits(t, html.String(), "\u202e")
		})
	}
}
