package review

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/passkey"
)

func TestFeedStateBadgesKeepTheirText(t *testing.T) {
	for _, tc := range []struct {
		state, group, label string
		run                 bool
	}{
		{"pending", "waiting", "Requested", false}, {"approved", "progress", "Approved", false},
		{"started", "progress", "Started", false}, {string(approval.RunnerWorking), "progress", "Running", true},
		{"executed", "progress", "Launch confirmed", true}, {"executed", "done", "Executed", false},
		{"failed", "problem", "Failed", false}, {"failed", "problem", "Launch failed", true},
		{"outcome_unknown", "problem", "Outcome unknown", false}, {"outcome_unknown", "problem", "Launch unknown", true},
		{"declined", "done", "Declined", false}, {"withdrawn", "done", "Withdrawn", false},
		{"expired", "problem", "Expired", false}, {string(approval.RunnerFinished), "done", "Finished", true},
		{string(approval.RunnerFailed), "problem", "Failed", true}, {string(approval.RunnerWaiting), "progress", "Waiting for input", true},
		{string(approval.RunnerStalled), "problem", "Stalled", true},
	} {
		item := approval.IncomingItem{Changed: approval.IncomingStep{State: tc.state, At: start}}
		if tc.run {
			item.Type = approval.Run
			item.Run = &approval.RunSummary{State: tc.state, At: start}
		}
		var b bytes.Buffer
		must(t, pages.ExecuteTemplate(&b, "incoming-item", makeFeedRow(item, start, "")))
		assertContains(t, b.String(), `class="feed-badge feed-badge-`+tc.group+`"><strong>`+tc.label+`</strong>`)
	}
	for _, tc := range []struct {
		end          approval.WindowEnd
		group, label string
	}{
		{"", "progress", "Opened"}, {approval.WindowEndedByPerson, "done", "Ended"}, {approval.WindowTripwire, "problem", "Ended"},
	} {
		item := approval.IncomingItem{WindowEvent: &approval.WindowEvent{At: start, End: tc.end}}
		var b bytes.Buffer
		must(t, pages.ExecuteTemplate(&b, "incoming-item", makeFeedRow(item, start, "")))
		assertContains(t, b.String(), `class="feed-badge feed-badge-`+tc.group+`"><strong>`+tc.label+`</strong>`, `<time datetime=`, `just now`)
		if strings.Contains(b.String(), "<blockquote>") || strings.Contains(b.String(), `href="/p/`) {
			t.Fatal("lifecycle card rendered a request reason or link")
		}
	}
}

func TestFeedReasonIsBoundedLabelledAndNotFromSealedContent(t *testing.T) {
	s, j := site(t, false, nil)
	const dmReason = "direct-message-reason"
	const prefix = "Fix <em>this</em>\u202e now. ghp_fixtureToken123 <https://example.test/hidden|false label> https://docs.example.test/secret"
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: prefix + " " + strings.Repeat("ñ", 500),
		Params: approval.Object{"checkout": "work", "model": "fixture/model", "prompt": "Run the check."}}, approval.PeerLabel{}, start)
	must(t, err)
	_, err = j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: strings.Repeat("ñ", 500), Params: p.Params}, approval.PeerLabel{}, start)
	must(t, err)
	slack := approval.Request{Type: approval.Post, Agent: "fixture", Reason: dmReason,
		Params: approval.Object{"workspace": "T1", "channel": "D1", "thread_ts": nil, "text": "A short draft."}}
	_, err = j.AddSlack(slack, approval.PeerLabel{}, start, approval.SlackPlacement{
		Account: "slack:user:U1", Visibility: approval.SlackDM, Conversation: "DM with Pat", WorkspaceLabel: "Fixture",
	})
	must(t, err)
	slack.Reason = "unverified-draft-reason"
	slack.Params["text"] = "Unverified draft <!channel>"
	_, err = j.Add(slack, approval.PeerLabel{}, start)
	must(t, err)
	run := proposeRun(t, j, "finished", start)
	startRun(t, j, run, start)
	must(t, j.SetResult(run.ID, approval.Result{ConfirmedBy: "reply"}, start))
	must(t, j.RecordRunner(run.ID, approval.RunnerEvent{Kind: approval.RunnerFinished, Text: "sealed-run-report"}, start))
	other := windowMerge(t, j)
	must(t, j.Decline(other.ID, "sealed-decline-note", start))
	// The history feed still uses bounded excerpts. Pending rows instead keep
	// the exact proposal in their signed-in detail disclosure.
	pending, err := j.Pending(start)
	must(t, err)
	for _, proposal := range pending {
		must(t, j.Decline(proposal.ID, "", start))
	}
	cookie := signIn(t, s)
	page := getPage(t, s, cookie, "/")
	assertContains(t, page, "<figcaption>Reason (agent's claim)</figcaption><blockquote><bdi>Fix &lt;em&gt;this&lt;/em&gt; now. [credential omitted] [link omitted] [link: docs.example.test]…</bdi></blockquote>",
		strings.Repeat("ñ", 239)+"…</bdi>", dmReason, "A short draft.", "unverified-draft-reason", "Unverified draft &lt;!channel&gt;", "Slack special mentions:")
	for _, forbidden := range []string{"<em>", "\u202e", "ghp_fixtureToken123", "false label", "example.test/",
		"sealed-decline-note", "sealed-run-report", strings.Repeat("ñ", 240)} {
		if strings.Contains(page, forbidden) {
			t.Errorf("homepage exposed %q", forbidden)
		}
	}
	snapshot, err := j.Incoming(start)
	must(t, err)
	for _, item := range snapshot.Items {
		if utf8.RuneCountInString(item.Reason) > 240 {
			t.Fatal("unsafe reason in view")
		}
	}
	assertContains(t, getPage(t, s, cookie, "/p/"+p.ID), "ghp_fixtureToken123", "false label", strings.Repeat("ñ", 500))
}

func TestFeedShowsRunReasonWithoutPromptExcerpt(t *testing.T) {
	s, j := site(t, false, nil)
	const reason = "Verify the export against the report from last week."
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: reason,
		Params: approval.Object{"checkout": "work", "model": "fixture/model", "prompt": "not-shown-after-launch"}}, approval.PeerLabel{}, start)
	must(t, err)
	startRun(t, j, p, start)
	must(t, j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply"}, start))
	must(t, j.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerWorking}, start))
	cookie := signIn(t, s)
	check := func(section, state string) {
		t.Helper()
		assertContains(t, section, state, reason)
		if strings.Contains(section, "not-shown-after-launch") || strings.Contains(section, "Prompt excerpt") {
			t.Fatal("run displayed a prompt excerpt after launch")
		}
	}
	strip, _ := homeSections(t, getPage(t, s, cookie, "/"))
	check(strip, "Running")
	detail := getPage(t, s, cookie, "/p/"+p.ID)
	assertContains(t, detail, "Recorded times (UTC)", "<li>Launch confirmed <time", "<li>Running <time")
	if strings.Contains(detail, "<li>runner_working") {
		t.Fatal("detail timeline rendered a raw runner state")
	}
	must(t, j.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerFinished, Text: "runner report"}, start))
	_, feed := homeSections(t, getPage(t, s, cookie, "/"))
	check(feed, "Finished")
}

func TestFeedLocalTimesTimelineAndRecordedMergeLinks(t *testing.T) {
	oldZone := time.Local
	time.Local = time.FixedZone("Fixture Pacific", -8*60*60)
	t.Cleanup(func() { time.Local = oldZone })
	now := time.Date(2026, 12, 1, 3, 12, 0, 0, time.UTC) // 19:12 on Nov 30 at the Mac
	s, j := site(t, false, func() time.Time { return now })
	s.SetActions(Actions{Targets: []CredentialTarget{{Service: "github", Origin: "https://api.github.com"}}})
	add := func(number int64, at time.Time) approval.Proposal {
		t.Helper()
		p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "Ship after checks pass.", Params: approval.Object{
			"repo": "acme/fixture", "number": number, "base": "main", "head": strings.Repeat("a", 40), "method": "squash",
		}}, approval.PeerLabel{}, at)
		must(t, err)
		return p
	}
	yesterday := now.Add(-23 * time.Hour)
	proposedAt := now.Add(-16 * time.Minute)
	p := add(23, proposedAt)
	add(24, yesterday)
	b, err := windowBinding(p)
	must(t, err)
	f, err := approval.Freeze(p, b, "")
	must(t, err)
	must(t, j.Approve(f, now.Add(-12*time.Minute)))
	_, err = j.Start(p.ID, now.Add(-10*time.Minute))
	must(t, err)
	cookie := signIn(t, s)
	page := getPage(t, s, cookie, "/")
	assertContains(t, page, `Merge · acme/fixture#24`, `title="29 Nov, 20:12 (2026-11-30T04:12:00Z)">23 hours ago</time>`)
	if strings.Contains(page, "/commit/") {
		t.Fatal("showed a commit before a confirmed result")
	}
	sha := strings.Repeat("b", 40)
	executedAt := now.Add(-8 * time.Minute)
	must(t, j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply", Native: "github:merge:" + sha}, executedAt))
	_, feed := homeSections(t, getPage(t, s, cookie, "/"))
	assertContains(t, feed, `<strong>Executed</strong></span> <time datetime="2026-12-01T03:04:00Z" title="2026-12-01T03:04:00Z">19:04</time> · 8 minutes ago`,
		`<details class="feed-timeline"><summary>Previous states</summary>`, `<li>Requested <time`, `<li>Approved <time`, `<li>Started <time`,
		`href="https://github.com/acme/fixture/commit/`+sha+`" rel="noreferrer"><code>bbbbbbb</code>`)
	detail := getPage(t, s, cookie, "/p/"+p.ID)
	assertContains(t, detail, "Recorded times (UTC)", `<time datetime="2026-12-01T03:04:00Z">2026-12-01T03:04:00Z</time>`)
	for _, origin := range []string{"https://enterprise.example", "https://api.github.com"} {
		row := itemContent(approval.IncomingItem{Type: approval.Merge, Merge: &approval.IncomingMerge{
			Repo: "acme/fixture", Number: 23, Origin: "https://enterprise.example", Commit: sha,
		}}, origin)
		if row.GitHubURL != "" || row.CommitURL != "" {
			t.Fatal("an Enterprise approval got a public GitHub link")
		}
	}
	invalid := itemContent(approval.IncomingItem{Type: approval.Merge, Merge: &approval.IncomingMerge{
		Repo: "acme/fixture", Number: 23, Commit: "old-unvalidated-result",
	}}, "https://api.github.com")
	if invalid.GitHubURL == "" || invalid.CommitURL != "" {
		t.Fatal("missing PR link or linked an invalid historic result")
	}
}

func TestFeedReasonDoesNotChangeApprovalHashesOrStatement(t *testing.T) {
	s, cookie, _, prf := registeredPreview(t)
	defer clear(prf)
	j := windowPreview(t, s)
	p := windowMerge(t, j)
	snapshot, err := j.Incoming(start)
	must(t, err)
	if len(snapshot.Items) != 1 || snapshot.Items[0].Reason != p.Reason {
		t.Fatal("missing projected reason")
	}
	b, err := windowBinding(p)
	must(t, err)
	actual, err := approval.Freeze(p, b, "")
	must(t, err)
	p.Reason = ""
	withoutReason, err := approval.Freeze(p, b, "")
	must(t, err)
	if !reflect.DeepEqual(actual, withoutReason) || actual.ParamsHash != p.ParamsHash {
		t.Fatal("reason entered an approval hash")
	}
	opts := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", url.Values{}, 200))
	nonce, err := base64.RawURLEncoding.DecodeString(opts.Nonce)
	must(t, err)
	statement := approval.NewWindowGrant(start)
	if !reflect.DeepEqual(statement.Statement(), approval.Object{"scope": approval.WindowScope, "not_after": statement.NotAfter}) {
		t.Fatal("unexpected window statement")
	}
	hash, err := passkey.ApproveAllChallenge(s.origin.URL(), j.ID(), nonce, []string{withoutReason.Hash}, statement)
	must(t, err)
	if opts.Challenge != base64.RawURLEncoding.EncodeToString(hash) {
		t.Fatal("projected reason changed the approve-all binding")
	}
}
