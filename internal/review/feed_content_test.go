package review

import (
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestIncomingRendersOnlyBoundedTextAndProviderLinks(t *testing.T) {
	s, j := site(t, true, nil)
	s.SetActions(Actions{Targets: []CredentialTarget{{Service: "github", Origin: "https://api.github.com"}}})
	const injected = "<img src=x>\u202e\u2066\t"
	merge, err := j.AddMerge(approval.Request{Type: approval.Merge, Agent: "claimed-agent", Reason: "fixture", Params: approval.Object{
		"repo": "owner/repo", "base": "main", "number": int64(812), "head": strings.Repeat("b", 40), "method": "squash",
	}}, approval.PeerLabel{}, start, approval.MergeDisplay{Title: injected + " title " + strings.Repeat("ü", 220) + " title-tail", Author: "pr-author"})
	must(t, err)
	run, err := j.Add(approval.Request{Type: approval.Run, Agent: "agent", Reason: "fixture", Params: approval.Object{
		"checkout": "work", "model": "tool/model", "prompt": injected + " https://prompt.example/path /Users/secret/work ghp_fixtureonly123 " + strings.Repeat("x", 241) + " prompt-tail\nline two",
	}}, approval.PeerLabel{}, start)
	must(t, err)
	post, err := j.AddSlack(approval.Request{Type: approval.Post, Agent: "agent", Reason: "fixture", Params: approval.Object{
		"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": injected + " line one\r\nline two <https://proposer.example|private-link-label>\nline three <!here>\u2028line four\nline five <!subteam^S1>",
	}}, approval.PeerLabel{}, start, approval.SlackPlacement{
		Account: "slack:user:U1", Visibility: approval.SlackPublic, Conversation: "#eng", WorkspaceLabel: "Acme",
	})
	must(t, err)
	cookie := signIn(t, s)
	strip, feed := homeSections(t, getPage(t, s, cookie, "/"))
	for _, section := range []string{strip, feed} {
		assertContains(t, section, merge.ID, run.ID, post.ID, "Merge owner/repo #812 → main · &lt;img src=x&gt; title", "pr-author", "claimed-agent", "(claimed)",
			`href="https://github.com/owner/repo/pull/812" rel="noreferrer"`, "Prompt excerpt (as proposed)", "Run an agent · work", "tool/model",
			"Post in Slack #eng · public · Acme", "Slack special mentions:", "&lt;img src=x&gt; line one\nline two [link omitted]\nline three &lt;!here&gt;\nline four",
			"[link omitted] [path omitted] [credential omitted]")
		for _, forbidden := range []string{"<img", "\u202e", "\u2066", "https://prompt.example", "/Users/secret/work", "https://proposer.example", "private-link-label",
			"ghp_fixtureonly123", "title-tail", "prompt-tail", "line two</pre>", "line five", "Open in Slack"} {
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
	assertContains(t, feed, "Posted in Slack #eng · public · Acme", `<strong>Executed</strong> · <time datetime="`+start.Format(time.RFC3339)+`"`,
		`href="https://app.slack.com/archives/C1/p1800000000123456" rel="noreferrer">Open in Slack`)
}

func TestFeedLinksRequireValidInputs(t *testing.T) {
	for _, row := range []struct{ origin, repo string }{
		{"", "owner/repo"}, {"https://example.test/escape", "owner/repo"}, {"https://foo@host.test", "owner/repo"},
		{"https://host.test", "../repo"}, {"https://host.test", "owner/repo?foo"},
	} {
		if got := pullURL(row.origin, row.repo, 812); got != "" {
			t.Errorf("unsafe pull URL: %s", got)
		}
	}
	if got := pullURL("https://enterprise.test:8443", "owner/repo", 812); got != "https://enterprise.test:8443/owner/repo/pull/812" {
		t.Errorf("enterprise link: %q", got)
	}
}
