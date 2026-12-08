package review

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestIncomingRendersPRCreateFailureLabels(t *testing.T) {
	s, j := site(t, false, nil)
	cases := []struct{ code, label string }{
		{"pr_exists", "A pull request is already open for this branch."},
		{"head_missing", "The branch was not found."},
		{"base_missing", "The base branch was not found."},
		{approval.PRCreatedAtOtherHead, "A pull request was opened, but at a different commit — check it on GitHub."},
		{"head_moved", "The branch no longer points to the approved commit."},
		{"repository_not_configured", "Pull request creation is not enabled for this repository."},
		{"repository_changed", "The repository did not match the approved repository."},
		{"destination_changed", "The destination no longer matches the approval."},
		{"account_mismatch", "The GitHub account did not match the configured account."},
		{"not_a_user", "The GitHub account is not a user account."},
		{"busy", "GitHub checks were busy or had reached their read limit."},
		{"credential_unavailable", "The GitHub credential was unavailable."},
		{"unavailable", "Beacon could not verify the pull request before sending it."},
		{"stopped", "Beacon stopped before sending the request to GitHub."},
		{"rejected", "GitHub rejected the request (HTTP 422)."},
		{"github_403", "GitHub rejected the request (HTTP 403)."},
		{"github_429", "GitHub rejected the request (HTTP 429)."},
		{"provider_error_text", ""},
	}
	for _, tc := range cases {
		p, err := j.Add(approval.Request{Type: approval.PRCreate, Agent: "fixture", Reason: "fixture", Params: approval.Object{
			"repo": "owner/repo", "head": "topic", "head_sha": strings.Repeat("a", 40), "base": "main",
			"title": "fixture", "body": "", "draft": false,
		}}, approval.PeerLabel{}, start)
		must(t, err)
		f, err := approval.Freeze(p, approval.Binding{Origin: "https://api.github.com", Account: "github:user:1",
			Destination: approval.Object{"head": "topic", "base": "main", "repository_id": int64(1)}}, "")
		must(t, err)
		must(t, j.ApproveAll([]approval.Frozen{f}, []byte{1}, nil, start))
		_, err = j.StartAsserted(p.ID, start)
		must(t, err)
		must(t, j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply", Error: tc.code}, start))
	}
	_, feed := homeSections(t, getPage(t, s, signIn(t, s), "/"))
	for _, tc := range cases {
		if tc.label != "" && !strings.Contains(feed, `<p class="feed-result">`+tc.label+`</p>`) {
			t.Errorf("missing label for %q: %q", tc.code, tc.label)
		}
	}
	if strings.Count(feed, "Failure code: <code>other</code>") != 1 || strings.Contains(feed, "provider_error_text") {
		t.Fatal("unrecognized failure was not masked, or a known failure was masked")
	}
}

func TestIncomingRendersOnlyBoundedTextAndProviderLinks(t *testing.T) {
	s, j := site(t, true, nil)
	s.SetActions(Actions{Targets: []CredentialTarget{{Service: "github", Origin: "https://api.github.com"}}})
	const invisible = "\u115f\u1160\u3164\uffa0\u17b4\u17b5"
	const injected = "<img src=x>\u202e\u2066\t" + invisible
	merge, err := j.AddMerge(approval.Request{Type: approval.Merge, Agent: "claimed-agent", Reason: "fixture", Params: approval.Object{
		"repo": "owner/repo", "base": "main", "number": int64(812), "head": strings.Repeat("b", 40), "method": "squash",
	}}, approval.PeerLabel{}, start, approval.MergeDisplay{Title: injected + " Fix /healthz handler " + strings.Repeat("ü", 220) + " title-tail", Author: "pr" + invisible + "-author"})
	must(t, err)
	run, err := j.Add(approval.Request{Type: approval.Run, Agent: "agent", Reason: "fixture", Params: approval.Object{
		"checkout": "work", "model": "tool/model", "prompt": injected + " https://prompt.example/path /Users/secret/work ghp_fixtureonly123 " + strings.Repeat("x", 241) + " prompt-tail\nline two",
	}}, approval.PeerLabel{}, start)
	must(t, err)
	post, err := j.AddSlack(approval.Request{Type: approval.Post, Agent: "agent", Reason: "fixture", Params: approval.Object{
		"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": injected + " line one /remind\r\nline two <https://proposer.example|private-link-label>\nline three <!here>\u2028line four https://user:secret@draft.example/private?q=x#section\nline five <!subteam^S1>",
	}}, approval.PeerLabel{}, start, approval.SlackPlacement{
		Account: "slack:user:U1", Visibility: approval.SlackPublic, Conversation: "#eng", WorkspaceLabel: "Acme",
	})
	must(t, err)
	cookie := signIn(t, s)
	strip, feed := homeSections(t, getPage(t, s, cookie, "/"))
	assertFeedOrder(t, feed)
	assertContains(t, strip, merge.ID, run.ID, post.ID, "Slack special mentions:", "ghp_fixtureonly123") // the expanded detail is exact
	var summaries strings.Builder
	for _, summary := range regexp.MustCompile(`(?s)<summary class="compact-summary">.*?</summary>`).FindAllString(strip, -1) {
		summaries.WriteString(summary)
	}
	for _, section := range []string{summaries.String()} {
		assertContains(t, section, "Merge · owner/repo#812", "into main at bbbbbbb · squash", "claimed-agent", "(claimed)",
			"Run an agent · work", "tool/model", "Post to Slack · #eng (Acme)", "&lt;img src=x&gt; line one /remind",
			"[link: prompt.example] /Users/secret/work [credential omitted]")
		if strings.ContainsAny(section, invisible) {
			t.Fatal("invisible characters escaped into the rendered feed")
		}
		for _, forbidden := range []string{"<img", "\u202e", "\u2066", "https://prompt.example", "https://proposer.example", "private-link-label", "user:secret", "private?q=x", "#section", `href="draft.example`,
			"ghp_fixtureonly123", "pr-author", "title-tail", "prompt-tail", "line two</pre>", "line five", "Open in Slack"} {
			if strings.Contains(section, forbidden) {
				t.Errorf("homepage showed %q", forbidden)
			}
		}
	}
	f, err := approval.Freeze(post, approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1",
		Destination: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil}}, "")
	must(t, err)
	must(t, j.Approve(f, start))
	_, err = j.Start(post.ID, start)
	must(t, err)
	must(t, j.SetResult(post.ID, approval.Result{ConfirmedBy: "reply", Native: "slack:message:C1:1800000000.123456"}, start))
	_, feed = homeSections(t, getPage(t, s, cookie, "/"))
	assertContains(t, feed, "Posted in Slack #eng · public · Acme", `<strong>Executed</strong></span> <time datetime="`+start.Format(time.RFC3339)+`"`,
		`href="https://app.slack.com/archives/C1/p1800000000123456" rel="noreferrer">Open in Slack`)
}

func TestIncomingShowsMaxLengthModel(t *testing.T) {
	s, j := site(t, false, nil)
	model := strings.Repeat("p", 80) + "/" + strings.Repeat("m", 120) + "#" + strings.Repeat("v", 32)
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "agent", Reason: "fixture", Params: approval.Object{
		"checkout": "work", "model": model, "prompt": "fixture",
	}}, approval.PeerLabel{}, start)
	must(t, err)
	cookie := signIn(t, s)
	strip, feed := homeSections(t, getPage(t, s, cookie, "/"))
	assertFeedOrder(t, strip, p.ID)
	assertFeedOrder(t, feed)
	assertContains(t, strip, model+" · new run")

	f, err := approval.Freeze(p, approval.Binding{Account: "local:user:fixture", Destination: approval.Object{
		"checkout_id": "fixture", "branch": "main",
	}}, "")
	must(t, err)
	must(t, j.Approve(f, start))
	_, err = j.Start(p.ID, start)
	must(t, err)
	must(t, j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply"}, start))
	strip, feed = homeSections(t, getPage(t, s, cookie, "/"))
	assertFeedOrder(t, strip, p.ID)
	assertFeedOrder(t, feed)
	assertContains(t, strip, "Approved model: <bdi>"+model+"</bdi>")
}

func TestFeedLinksRequireValidInputs(t *testing.T) {
	for _, row := range []struct{ origin, repo string }{
		{"", "owner/repo"}, {"https://example.test/escape", "owner/repo"}, {"https://foo@host.test", "owner/repo"},
		{"https://api.github.com", "../repo"}, {"https://api.github.com", "owner/repo?foo"},
		{"https://enterprise.test:8443", "owner/repo"}, {"https://api.github.com:8443", "owner/repo"},
	} {
		if got := pullURL(row.origin, row.repo, 812); got != "" {
			t.Errorf("unsafe pull URL: %s", got)
		}
	}
	for _, origin := range []string{"https://api.github.com", "https://api.github.com:443", "https://github.com"} {
		if got := pullURL(origin, "owner/repo", 812); got != "https://github.com/owner/repo/pull/812" {
			t.Errorf("wrong public GitHub link for %q: %q", origin, got)
		}
	}
}

func TestFeedAndDetailShareInvisibleCharacterSet(t *testing.T) {
	for _, r := range "\u115f\u1160\u3164\uffa0\u17b4\u17b5\u202e\u2066\t" {
		raw := "left" + string(r) + "right"
		var b bytes.Buffer
		must(t, pages.ExecuteTemplate(&b, "feed-content", feedContent{Author: raw, Model: raw, Excerpt: raw}))
		if got := b.String(); strings.ContainsRune(got, r) || strings.Count(got, "leftright") != 3 {
			t.Errorf("feed did not strip U+%04X: %q", r, got)
		}
		want := fmt.Sprintf("left⟨U+%04X⟩right", r)
		if r == '\t' {
			want = raw
		}
		if got := visibleText(raw); got != want {
			t.Errorf("detail shows %q, want %q", got, want)
		}
	}
}

func TestPendingMergeCardTitleAbsenceReasons(t *testing.T) {
	for _, tc := range []struct {
		state approval.MergeLabelState
		code  approval.MergeLabelCode
		retry bool
		want  string
	}{
		{want: "not read yet"},
		{approval.MergeLabelFailed, approval.MergeLabelVault, true, "lookup failed (credential_unavailable), retrying"},
		{approval.MergeLabelFailed, approval.MergeLabelRead, false, "lookup failed (unavailable), retries stopped"},
		{approval.MergeLabelPaused, "", true, "paused (GitHub quota)"},
		{approval.MergeLabelUnlisted, "", false, "repository not listed"},
		{approval.MergeLabelMoved, "", false, "did not match the pinned head or base when read"},
	} {
		item := approval.IncomingItem{ID: "fixture", Type: approval.Merge, Changed: approval.IncomingStep{State: "pending"},
			Merge: &approval.IncomingMerge{Repo: "owner/repo", Base: "main", Number: 1,
				LabelState: tc.state, LabelFailure: tc.code, LabelRetry: tc.retry}}
		w := httptest.NewRecorder()
		render(w, "incoming-item", http.StatusOK, makeFeedRow(item, start, ""))
		expectStatus(t, w, http.StatusOK)
		assertContains(t, w.Body.String(), "Pull request title: "+tc.want)
	}
}

func TestNonpendingMergeCardDoesNotPromiseALookup(t *testing.T) {
	for _, state := range []string{"approved", "declined", "expired", "superseded", "executed", "failed", "started", "outcome_unknown", "withdrawn"} {
		t.Run(state, func(t *testing.T) {
			for _, merge := range []*approval.IncomingMerge{
				nil,
				{Repo: "owner/repo", Base: "main", Number: 1},
				{Repo: "owner/repo", Base: "main", Number: 1, LabelState: approval.MergeLabelFailed, LabelRetry: true},
				{Repo: "owner/repo", Base: "main", Number: 1, LabelState: approval.MergeLabelPaused},
			} {
				item := approval.IncomingItem{ID: "fixture", Type: approval.Merge, Merge: merge, Changed: approval.IncomingStep{State: state}}
				w := httptest.NewRecorder()
				render(w, "incoming-item", http.StatusOK, makeFeedRow(item, start, ""))
				expectStatus(t, w, http.StatusOK)
				assertContains(t, w.Body.String(), "Pull request title: title was not read</div>")
				if strings.Contains(w.Body.String(), "yet") {
					t.Fatal("nonpending request promises a title")
				}
			}
		})
	}
}

func TestHomepageMergeTitleFollowsJournalState(t *testing.T) {
	s, j := site(t, false, nil)
	add := func(number int64) approval.Proposal {
		p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: approval.Object{
			"repo": "owner/repo", "base": "main", "number": number, "head": strings.Repeat("b", 40), "method": "squash",
		}}, approval.PeerLabel{}, start)
		must(t, err)
		return p
	}
	pending, declined := add(1), add(2)
	must(t, j.Decline(declined.ID, "", start))
	labels := j.OpenMergeLabels()
	s.SetMergeLabels(labels)
	cookie := signIn(t, s)
	strip, feed := homeSections(t, getPage(t, s, cookie, "/"))
	assertFeedOrder(t, strip, pending.ID)
	assertFeedOrder(t, feed, declined.ID)
	assertContains(t, strip, "Merge · owner/repo#1")
	assertContains(t, feed, "Pull request title: title was not read")
	if strings.Contains(feed, "yet") {
		t.Fatal("decided proposal in Incoming promises a lookup")
	}
	if detail := getPage(t, s, cookie, "/p/"+declined.ID); strings.Contains(detail, "Pull request title:") {
		t.Fatal("detail unexpectedly uses the homepage label status")
	}

	// A label that arrives after the decision still shows, as separate author text.
	const title, author = "Untrusted title", "fixture-author"
	if !labels.Save(&approval.MergeLabelSnapshot{Entries: map[string]approval.MergeLabel{
		declined.ID: {Head: strings.Repeat("b", 40), State: approval.MergeLabelReady, MergeDisplay: approval.MergeDisplay{Title: title, Author: author}},
	}}, start) {
		t.Fatal("could not save fixture label")
	}
	_, feed = homeSections(t, getPage(t, s, cookie, "/"))
	assertContains(t, feed, "Title (author's text, not checked): <bdi>"+title+"</bdi>", "Pull request author: <bdi>"+author+"</bdi>")
	_, heading, found := strings.Cut(feed, `<div class="feed-heading">`)
	heading, _, closed := strings.Cut(heading, "</div>")
	if !found || !closed || strings.Contains(heading, title) || strings.Contains(heading, author) {
		t.Fatal("author text entered the heading")
	}
}
