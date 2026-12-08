package review

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func homeSections(t *testing.T, page string) (strip, feed string) {
	t.Helper()
	strip, feed, ok := strings.Cut(page, `<section id="incoming"`)
	h1, needs := strings.Index(strip, `<h1>`), strings.Index(strip, `<h2 id="needs-you-heading">Needs you</h2>`)
	if !ok || h1 < 0 || needs <= h1 || !strings.Contains(feed, `<h2 id="incoming-heading">Incoming</h2>`) {
		t.Fatal("missing Needs you or Incoming section")
	}
	return strip, feed
}

func getPage(t *testing.T, s *Site, cookie *http.Cookie, path string) string {
	t.Helper()
	r := s.request("GET", path, nil)
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, http.StatusOK)
	securityHeaders(t, w, s.origin.Secure())
	return w.Body.String()
}

var detailLinks = regexp.MustCompile(`href="/p/([^"]+)"`)

func assertFeedOrder(t *testing.T, feed string, want ...string) {
	t.Helper()
	var got []string
	for _, m := range detailLinks.FindAllStringSubmatch(feed, -1) {
		got = append(got, m[1])
	}
	if !slices.Equal(got, want) {
		t.Fatalf("feed IDs: %v, want %v", got, want)
	}
}

func assertContains(t *testing.T, page string, want ...string) {
	t.Helper()
	for _, text := range want {
		if !strings.Contains(page, text) {
			t.Errorf("page missing %q", text)
		}
	}
}

func TestHomeHeadingRendersDecorativeMark(t *testing.T) {
	s, _ := site(t, false, nil)
	page := getPage(t, s, signIn(t, s), "/")
	assertContains(t, page, `<title>Incoming · Beacon</title>`)

	const mark = `class="crossterra-mark"`
	_, afterOpen, _ := strings.Cut(page, "<h1>")
	heading, _, closed := strings.Cut(afterOpen, "</h1>")
	svg, _, _ := strings.Cut(heading, ">")
	if !closed || !strings.HasPrefix(svg, "<svg ") || !strings.Contains(svg, mark) || strings.Count(page, mark) != 1 {
		t.Fatalf("expected one mark at the start of the home heading, got %q", heading)
	}
	assertContains(t, svg, `viewBox="0 0 142 111"`, `fill="currentColor"`, `aria-hidden="true"`, `focusable="false"`)
	assertContains(t, svg, ` width="26"`, ` height="20"`)
	if text := regexp.MustCompile(`<[^>]*>`).ReplaceAllString(heading, ""); text != "Beacon" {
		t.Errorf("heading text = %q, want Beacon", text)
	}
}

func TestIncomingPagesAreStableAcrossNewArrivalsAndMoves(t *testing.T) {
	at := start.Add(time.Minute)
	s, j := site(t, false, func() time.Time { return at })
	cookie := signIn(t, s)
	add := func(when time.Time) string {
		t.Helper()
		p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: approval.Object{
			"checkout": "test", "model": "test/model", "prompt": "fixture",
		}}, approval.PeerLabel{}, when)
		must(t, err)
		return p.ID
	}
	var ids []string
	for range feedPageSize + 5 {
		id := add(start)
		must(t, j.Decline(id, "", start)) // all timestamps tie; journal sequence breaks the tie
		ids = append(ids, id)
	}
	slices.Reverse(ids)
	var standing []string
	for range feedPageSize + 1 {
		standing = append(standing, add(start.Add(time.Second))) // None may take a page slot.
	}
	active := proposeRun(t, j, "active", start.Add(2*time.Second))
	startRun(t, j, active, start.Add(2*time.Second))
	must(t, j.SetResult(active.ID, approval.Result{ConfirmedBy: "reply"}, start.Add(2*time.Second)))
	standing = append(standing, active.ID)
	firstPage := getPage(t, s, cookie, "/")
	strip, feed := homeSections(t, firstPage)
	assertFeedOrder(t, feed, ids[:feedPageSize]...)
	assertFeedOrder(t, strip, standing...)
	older := regexp.MustCompile(`href="(/\?before=[^#"]+)#incoming">Older items`).FindStringSubmatch(feed)
	if len(older) != 2 {
		t.Fatal("no older-page link")
	}
	sameTime := add(start)
	must(t, j.Decline(sameTime, "", start))
	backdated := add(start.Add(-time.Second))
	must(t, j.Decline(backdated, "", start.Add(-time.Second)))
	newest := add(at.Add(-time.Second))
	must(t, j.Decline(newest, "", at.Add(-time.Second)))
	at = at.Add(time.Millisecond)
	moved := standing[len(standing)-2]
	must(t, j.Decline(moved, "fixture", at))
	must(t, j.RecordRunner(active.ID, approval.RunnerEvent{Kind: approval.RunnerFinished, Text: "fixture"}, at))
	olderStrip, olderFeed := homeSections(t, getPage(t, s, cookie, older[1]))
	assertFeedOrder(t, olderStrip, standing[:len(standing)-2]...)
	assertFeedOrder(t, olderFeed, ids[feedPageSize:]...)
	assertContains(t, olderFeed, `href="/#incoming">Most recent items`)
	if strings.Contains(olderFeed, ">Older items</a>") {
		t.Fatal("oldest page still offers another page")
	}
	strip, feed = homeSections(t, getPage(t, s, cookie, "/"))
	assertFeedOrder(t, feed, append([]string{active.ID, moved, newest, sameTime}, ids[:feedPageSize-4]...)...)
	assertContains(t, feed, "<strong>Declined</strong>", `datetime="`+at.Format(time.RFC3339Nano)+`"`, "Previous states")
	for _, tc := range []struct{ path, want string }{
		{"/?x=%zz", feed}, {older[1] + "&x=%zz", olderFeed},
	} {
		_, got := homeSections(t, getPage(t, s, cookie, tc.path))
		if got != tc.want {
			t.Fatalf("unrelated malformed parameter changed feed: %s", tc.path)
		}
	}
	assertFeedOrder(t, strip, standing[:len(standing)-2]...)
	for _, path := range []string{"/", older[1]} {
		w := request(s, s.request("GET", path, nil))
		expectStatus(t, w, http.StatusUnauthorized)
		if strings.Contains(w.Body.String(), ids[0]) || strings.Contains(w.Body.String(), ids[len(ids)-1]) {
			t.Fatal("signed-out page disclosed feed history")
		}
	}
	for _, path := range []string{"/?before=", "/?before=%", "/?before=1.0.1", "/?before=1.2.1", "/?before=1.1.9999", older[1] + "&before=0.1.1"} {
		r := s.request("GET", path, nil)
		r.AddCookie(cookie)
		expectStatus(t, request(s, r), http.StatusNotFound)
	}
}

const (
	privatePrompt = "fixture-private-prompt"
	privateReport = "fixture-private-report"
	privatePath   = "/private/fixture/checkout"
	privateSlack  = "fixture-slack-draft https://example.test/private-draft"
	approvedModel = "test/approved-model#high"
)

func proposeRun(t *testing.T, j *approval.Journal, checkout string, at time.Time) approval.Proposal {
	t.Helper()
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "reason", Params: approval.Object{
		"checkout": checkout, "prompt": privatePrompt + "\nfixture-private-later-prompt", "model": "test/proposed-model",
	}}, approval.PeerLabel{Executable: privatePath + "/bin/opencode"}, at)
	must(t, err)
	return p
}

func startRun(t *testing.T, j *approval.Journal, p approval.Proposal, at time.Time) string {
	t.Helper()
	f, err := approval.Freeze(p, approval.Binding{Account: "linux:user:fixture", Destination: approval.Object{
		"checkout_id": privatePath, "branch": "main",
	}}, approvedModel)
	must(t, err)
	must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture-credential"), nil, at))
	_, err = j.StartAsserted(p.ID, at)
	must(t, err)
	permit, err := j.ClaimRunDispatch(p.ID, 42, at)
	must(t, err)
	return permit
}

func TestIncomingHomepageDoesNotShowPrivateContent(t *testing.T) {
	at := start.Add(time.Minute)
	s, j := site(t, false, func() time.Time { return at })
	cookie := signIn(t, s)
	strip, feed := homeSections(t, getPage(t, s, cookie, "/"))
	assertContains(t, strip, "No pending proposals.")
	assertContains(t, feed, "No incoming requests recorded.")
	pending := proposeRun(t, j, "pending-checkout", start)
	run := proposeRun(t, j, "work-checkout", start)
	startRun(t, j, run, start)
	must(t, j.SetResult(run.ID, approval.Result{ConfirmedBy: "reply"}, start))
	workingAt := start.Add(time.Second)
	must(t, j.RecordRunner(run.ID, approval.RunnerEvent{Kind: approval.RunnerWorking}, workingAt))
	strip, feed = homeSections(t, getPage(t, s, cookie, "/"))
	assertFeedOrder(t, strip, pending.ID, run.ID)
	assertFeedOrder(t, feed)
	assertContains(t, strip, "<strong>Running</strong>", workingAt.Format(time.RFC3339), "1m0s (running)", "Launch confirmed", "Run an agent")
	post, err := j.AddSlack(approval.Request{Type: approval.Post, Agent: "fixture", Reason: "reason", Params: approval.Object{
		"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": privateSlack,
	}}, approval.PeerLabel{}, start.Add(2*time.Second), approval.SlackPlacement{
		Account: "slack:user:U1", Visibility: approval.SlackPublic, Conversation: "#eng", WorkspaceLabel: "Acme",
	})
	must(t, err)
	finishedAt := start.Add(3 * time.Second)
	must(t, j.RecordRunner(run.ID, approval.RunnerEvent{Kind: approval.RunnerFinished, Text: privateReport, SpendUSD: 1.25}, finishedAt))
	must(t, j.RecordRunner(run.ID, approval.RunnerEvent{Kind: approval.RunnerClosed}, finishedAt.Add(time.Second)))
	const (
		claimedReason      = "fixture-claimed-proposer-reason"
		privateRepo        = "fixture-org/private-merge-repo"
		privateMergeError  = "fixture_private_merge_error"
		privateRunnerError = "fixture_private_runner_error"
		privateNote        = "fixture-private-decline-note"
		privateMergeText   = "fixture private provider failure text"
		privateRunText     = "fixture private runner failure text"
	)
	privateHead := strings.Repeat("cafe", 10)
	merge, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: claimedReason, Params: approval.Object{
		"repo": privateRepo, "number": int64(78), "base": "main", "head": privateHead, "method": "squash",
	}}, approval.PeerLabel{}, start)
	must(t, err)
	f, err := approval.Freeze(merge, approval.Binding{Origin: "https://api.github.com", Account: "github:user:123",
		Destination: approval.Object{"repository_id": int64(456), "pr": int64(78), "base": "main"}}, "")
	must(t, err)
	must(t, j.Approve(f, start))
	_, err = j.Start(merge.ID, start)
	must(t, err)
	must(t, j.SetResult(merge.ID, approval.Result{ConfirmedBy: "reply", Error: privateMergeError, Text: privateMergeText}, start.Add(4*time.Second)))
	failedRun := proposeRun(t, j, "failed", start)
	startRun(t, j, failedRun, start)
	must(t, j.SetResult(failedRun.ID, approval.Result{ConfirmedBy: "reply"}, start))
	must(t, j.RecordRunner(failedRun.ID, approval.RunnerEvent{Kind: approval.RunnerFailed, Error: privateRunnerError, Text: privateRunText}, start.Add(5*time.Second)))
	declined := proposeRun(t, j, "declined", start)
	must(t, j.Decline(declined.ID, privateNote, start.Add(6*time.Second)))
	page := getPage(t, s, cookie, "/")
	strip, feed = homeSections(t, page)
	assertFeedOrder(t, strip, pending.ID, post.ID)
	assertFeedOrder(t, feed, declined.ID, failedRun.ID, merge.ID, run.ID)
	assertContains(t, feed, "work-checkout", approvedModel, `<strong>Finished</strong></span> <time datetime="`+finishedAt.Format(time.RFC3339)+`"`,
		"Duration: 3s", "Reported spend: $1.25")
	assertContains(t, strip, "Post in Slack #eng · public · Acme")
	assertContains(t, page, privatePrompt, "fixture-slack-draft [link: example.test]", "test/proposed-model", privateRepo, claimedReason)
	page = strings.Replace(page, `<script `+refreshScript+` data-refresh="list" defer></script>`, "", 1)
	for _, omitted := range []string{"fixture-private-later-prompt", privateReport, privatePath, privateSlack, "https://example.test/",
		"fixture-credential", "runner_closed", "<script", privateHead, privateMergeError, privateRunnerError,
		privateNote, privateMergeText, privateRunText} {
		if strings.Contains(page, omitted) {
			t.Errorf("homepage disclosed %q", omitted)
		}
	}
	assertContains(t, getPage(t, s, cookie, "/p/"+run.ID), privatePrompt, privateReport, privatePath)
	assertContains(t, getPage(t, s, cookie, "/p/"+post.ID), privateSlack)
	assertContains(t, getPage(t, s, cookie, "/p/"+merge.ID), privateRepo, privateHead, claimedReason, privateMergeError, privateMergeText)
	assertContains(t, getPage(t, s, cookie, "/p/"+failedRun.ID), privateRunnerError, privateRunText)
}

func TestIncomingLinksKeepExistingDetailControls(t *testing.T) {
	s, j := site(t, false, nil)
	pending := proposeRun(t, j, "review", start)
	active := proposeRun(t, j, "active", start)
	startRun(t, j, active, start)
	must(t, j.SetResult(active.ID, approval.Result{ConfirmedBy: "reply"}, start))
	unknown := addPost(t, s)
	f, err := approval.Freeze(unknown, approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1",
		Destination: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil}}, "")
	must(t, err)
	must(t, j.Approve(f, start))
	_, err = j.Start(unknown.ID, start)
	must(t, err)
	must(t, j.Unknown(unknown.ID, "lost_reply", start))
	s.SetActions(Actions{
		Resolve:    func(context.Context, approval.Proposal) (approval.Resolved, error) { return approval.Resolved{}, nil },
		CanStopRun: func(id string) bool { return id == active.ID },
		StopRun: func(id string) error {
			return j.RecordRunner(id, approval.RunnerEvent{Kind: approval.RunnerFailed, Error: "stopped"}, start)
		},
		ReadBack: func(_ context.Context, v approval.View) error {
			return j.SetResult(v.ID, approval.Result{ConfirmedBy: "read_back", Native: "slack:message:C1:1.000000"}, start)
		},
		Checkouts: []Checkout{{Name: "review", Path: privatePath}},
	})
	cookie := signIn(t, s)
	page := getPage(t, s, cookie, "/")
	strip, feed := homeSections(t, page)
	assertContains(t, strip, `href="/settings"`, `href="/passkeys/new"`)
	assertFeedOrder(t, strip, pending.ID, unknown.ID, active.ID)
	assertFeedOrder(t, feed)
	if strings.Contains(strip, `type="checkbox"`) || strings.Contains(page, privatePath) {
		t.Fatal("run can join a batch or configuration path escaped Settings")
	}
	for _, tc := range []struct {
		id, action, label string
	}{
		{pending.ID, "/decline", "Decline"},
		{active.ID, "/stop-run", "Stop run"},
		{unknown.ID, "/read-back", "Read again"},
	} {
		path := "/p/" + tc.id
		detail := getPage(t, s, cookie, path)
		assertContains(t, detail, `action="`+tc.action+`"`, tc.label)
		if tc.id == pending.ID {
			assertContains(t, detail, `action="/freeze"`, "Resolve and review")
		}
		w := reviewForm(s, cookie, tc.action, tc.id)
		expectStatus(t, w, http.StatusSeeOther)
		if w.Header().Get("Location") != path {
			t.Fatalf("%s did not redirect to its proposal", tc.action)
		}
	}
	strip, feed = homeSections(t, getPage(t, s, cookie, "/"))
	assertFeedOrder(t, feed, unknown.ID, active.ID, pending.ID)
	assertContains(t, strip, "No pending proposals.")
	assertContains(t, feed, "<strong>Declined</strong>", "<strong>Failed</strong>", "<strong>Executed</strong>")
	assertContains(t, feed, "Failure code: <code>stopped</code>")
}

func TestReviewCanStopTrackedRunWithUnconfirmedLaunch(t *testing.T) {
	s, j := site(t, false, nil)
	p := proposeRun(t, j, "tracked", start)
	startRun(t, j, p, start)
	must(t, j.Unknown(p.ID, "launch_unconfirmed", start))
	stops := 0
	s.SetActions(Actions{
		CanStopRun: func(id string) bool { return id == p.ID },
		StopRun: func(id string) error {
			if id != p.ID {
				t.Fatal("stop addressed the wrong run")
			}
			stops++
			return nil
		},
	})
	cookie := signIn(t, s)
	assertContains(t, getPage(t, s, cookie, "/p/"+p.ID), `action="/stop-run"`, "Stop run")
	expectStatus(t, reviewForm(s, cookie, "/stop-run", p.ID), http.StatusSeeOther)
	v, _, err := j.Get(p.ID, start)
	must(t, err)
	if stops != 1 || v.Status != "outcome_unknown" {
		t.Fatalf("stop changed an uncertain outcome: %d stops, %s", stops, v.Status)
	}
}

func TestNeedsYouKeepsUnknownOutcomesAndActiveRunsAcrossPages(t *testing.T) {
	s, j := site(t, false, func() time.Time { return start.Add(time.Minute) })
	post := addPost(t, s)
	f, err := approval.Freeze(post, approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1",
		Destination: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil}}, "")
	must(t, err)
	must(t, j.Approve(f, start))
	_, err = j.Start(post.ID, start)
	must(t, err)
	must(t, j.Unknown(post.ID, "lost_reply", start))
	unknownRun := proposeRun(t, j, "unknown", start)
	startRun(t, j, unknownRun, start)
	must(t, j.Unknown(unknownRun.ID, "launch_unconfirmed", start))
	active := proposeRun(t, j, "active", start)
	startRun(t, j, active, start)
	must(t, j.SetResult(active.ID, approval.Result{ConfirmedBy: "reply"}, start))
	for range feedPageSize + 1 {
		p := proposeRun(t, j, "newer", start.Add(time.Second))
		must(t, j.Decline(p.ID, "", start.Add(time.Second)))
	}
	cookie := signIn(t, s)
	strip, feed := homeSections(t, getPage(t, s, cookie, "/"))
	assertFeedOrder(t, strip, active.ID) // Without ReadBack, only the active run is pinned.
	if strings.Contains(strip, "Unknown outcomes") || strings.Contains(feed, post.ID) || strings.Contains(feed, active.ID) {
		t.Fatal("unexpected unknown outcome without a handler, or fixture did not push items off first page")
	}
	s.SetActions(Actions{
		Resolve: func(context.Context, approval.Proposal) (approval.Resolved, error) { return approval.Resolved{}, nil },
		ReadBack: func(_ context.Context, v approval.View) error {
			return j.SetResult(v.ID, approval.Result{ConfirmedBy: "read_back", Native: "slack:message:C1:1.000000"}, s.now())
		},
	})
	strip, feed = homeSections(t, getPage(t, s, cookie, "/"))
	assertContains(t, strip, "Unknown outcomes", "Active runs", "This service has no action handler configured.")
	assertFeedOrder(t, strip, post.ID, active.ID) // Unknown launch belongs to history only.
	older := regexp.MustCompile(`href="(/\?before=[^#"]+)#incoming">Older items`).FindStringSubmatch(feed)
	if len(older) != 2 {
		t.Fatal("no older-page link")
	}
	strip, feed = homeSections(t, getPage(t, s, cookie, older[1]))
	assertFeedOrder(t, strip, post.ID, active.ID)
	assertContains(t, feed, unknownRun.ID, "Launch unknown")
	if strings.Contains(feed, post.ID) || strings.Contains(feed, active.ID) {
		t.Fatal("older page duplicated a standing item")
	}
	expectStatus(t, reviewForm(s, cookie, "/read-back", post.ID), http.StatusSeeOther)
	strip, _ = homeSections(t, getPage(t, s, cookie, "/"))
	assertFeedOrder(t, strip, active.ID)
	if strings.Contains(strip, "Unknown outcomes") {
		t.Fatal("settled outcome is still pinned")
	}
}

func TestIncomingRunDurationUsesRecoveredLaunchPermit(t *testing.T) {
	at := start.Add(15 * time.Minute)
	s, j := site(t, false, func() time.Time { return at })
	p := proposeRun(t, j, "recovered-checkout", start)
	permit := startRun(t, j, p, start)
	must(t, os.MkdirAll(filepath.Join(s.state, "runs", p.RunnerID), 0o700))
	must(t, approval.PersistRunExec(s.state, p.RunnerID, 42, permit))
	must(t, j.Close())
	reopened, err := approval.OpenJournal(s.state, at, "")
	must(t, err)
	t.Cleanup(func() { must(t, reopened.Close()) })
	must(t, reopened.RecoverRuns(at, nil))
	restarted := New(s.origin, reopened, func() time.Time { return at })
	restarted.SetState(s.state)
	s = restarted
	_, feed := homeSections(t, getPage(t, s, signIn(t, s), "/"))
	assertFeedOrder(t, feed, p.ID)
	assertContains(t, feed, "<strong>Failed</strong>", "Duration: 15m0s", "Reported spend: Not reported")
}

func TestRunRowDuration(t *testing.T) {
	for _, tc := range []struct {
		name    string
		elapsed time.Duration
		state   approval.RunnerKind
		want    string
	}{
		{"clock moves backwards", -time.Second, approval.RunnerFinished, "Unavailable"},
		{"clock moves backwards while running", -time.Second, approval.RunnerWorking, "Unavailable (running)"},
		{"under a second", 500 * time.Millisecond, approval.RunnerFinished, "<1s"},
		{"under a second while running", 500 * time.Millisecond, approval.RunnerWorking, "<1s (running)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			end := start.Add(tc.elapsed)
			row := formatRun(approval.RunSummary{LaunchedAt: start, At: end, State: string(tc.state)}, end)
			if row.Duration != tc.want {
				t.Fatalf("duration = %q, want %q", row.Duration, tc.want)
			}
		})
	}
}
