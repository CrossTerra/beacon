package review

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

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
	for _, section := range []string{strip} {
		assertContains(t, section, merge.ID, run.ID, post.ID, "Merge owner/repo #812 → main</bdi>", "Title (author's text, not checked): <bdi>&lt;img src=x&gt; Fix /healthz handler", "claimed-agent", "(claimed)",
			`href="https://github.com/owner/repo/pull/812" rel="noreferrer"`, "Prompt excerpt (as proposed)", "Run an agent · work", "tool/model",
			"Post in Slack #eng · public · Acme", "Slack special mentions:", "&lt;img src=x&gt; line one /remind\nline two [link omitted]\nline three &lt;!here&gt;\nline four [link: draft.example]",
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
	assertContains(t, strip, "Proposed model: <bdi>"+model+"</bdi>")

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

func TestMergeCardLabelsTitleAndEachAbsenceReason(t *testing.T) {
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
		item := approval.IncomingItem{ID: "fixture", Type: approval.Merge, Merge: &approval.IncomingMerge{Repo: "owner/repo", Base: "main", Number: 1,
			LabelState: tc.state, LabelFailure: tc.code, LabelRetry: tc.retry}}
		w := httptest.NewRecorder()
		render(w, "incoming-item", http.StatusOK, makeFeedRow(item, start, ""))
		expectStatus(t, w, http.StatusOK)
		assertContains(t, w.Body.String(), "Pull request title: "+tc.want)
	}
}
