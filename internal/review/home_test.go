package review

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestAgentRunsHomepage(t *testing.T) {
	now := start.Add(time.Hour)
	s, j := site(t, false, func() time.Time { return now })
	cookie := signIn(t, s)
	get := func(path string) string {
		t.Helper()
		r := s.request("GET", path, nil)
		r.AddCookie(cookie)
		w := request(s, r)
		expectStatus(t, w, http.StatusOK)
		return w.Body.String()
	}
	runSection := func(page string) string {
		t.Helper()
		_, section, ok := strings.Cut(page, `<section id="agent-runs"`)
		if !ok {
			t.Fatal("Agent runs section missing")
		}
		return section
	}
	if page := get("/"); !strings.Contains(page, "No pending proposals.") || !strings.Contains(runSection(page), "No agent runs recorded.") {
		t.Fatal("missing empty state")
	}

	const prompt = "fixture-private-prompt"
	const report = "fixture-private-report"
	const rawPath = "/private/fixture/checkout"
	const model = "test/approved-model"
	propose := func(checkout string, at time.Time) approval.Proposal {
		t.Helper()
		p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "reason", Params: approval.Object{
			"checkout": checkout, "prompt": prompt, "model": "test/proposed-model",
		}}, approval.PeerLabel{Executable: rawPath + "/bin/opencode"}, at)
		must(t, err)
		return p
	}
	begin := func(checkout string, at time.Time) (id, permit string) {
		t.Helper()
		p := propose(checkout, at)
		f, err := approval.Freeze(p, approval.Binding{Account: "linux:user:fixture", Destination: approval.Object{
			"checkout_id": rawPath, "branch": "main",
		}}, model)
		must(t, err)
		must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture-credential"), nil, at))
		_, err = j.StartAsserted(p.ID, at)
		must(t, err)
		permit, err = j.ClaimRunDispatch(p.ID, 42, at)
		must(t, err)
		return p.ID, permit
	}
	confirm := func(id string, at time.Time) {
		t.Helper()
		must(t, j.SetResult(id, approval.Result{ConfirmedBy: "reply"}, at))
	}
	finished := func(at time.Time, event approval.RunnerEvent) string {
		t.Helper()
		id, _ := begin("past-checkout", at.Add(-time.Second))
		confirm(id, at.Add(-time.Second))
		must(t, j.RecordRunner(id, event, at))
		must(t, j.RecordRunner(id, approval.RunnerEvent{Kind: approval.RunnerClosed}, at.Add(time.Second)))
		return id
	}
	pending := propose("pending-checkout", start)
	active, _ := begin("active-checkout", start)
	confirm(active, start)
	workingAt := start.Add(time.Second)
	must(t, j.RecordRunner(active, approval.RunnerEvent{Kind: approval.RunnerWorking}, workingAt))
	var past []string
	for i := range runHistoryPageSize + 1 {
		past = append(past, finished(start.Add(time.Duration(i+1)*time.Minute), approval.RunnerEvent{Kind: approval.RunnerFinished, Text: report, SpendUSD: 1.25}))
	}
	failed := finished(start.Add(30*time.Minute), approval.RunnerEvent{Kind: approval.RunnerFailed, Error: "exit_failed", Text: report})
	past = append(past, failed)
	unknown, _ := begin("unknown-checkout", start.Add(40*time.Minute))
	must(t, j.Unknown(unknown, "launch_unconfirmed", start.Add(41*time.Minute)))
	past = append(past, unknown)
	slices.Reverse(past)

	link := func(id string) string { return `href="/p/` + id + `"` }
	checkCells := func(page, id string, wants ...string) {
		t.Helper()
		_, rest, found := strings.Cut(page, link(id))
		row, _, closed := strings.Cut(rest, "</tr>")
		if !found || !closed {
			t.Fatalf("no row for %s", id)
		}
		for _, want := range wants {
			if !strings.Contains(row, "<td>"+want+"</td>") {
				t.Errorf("row for %s missing cell %q", id, want)
			}
		}
	}
	checkRows := func(page string, ids ...string) {
		t.Helper()
		if n := strings.Count(page, `href="/p/`); n != len(ids) {
			t.Fatalf("got %d rows, want %d", n, len(ids))
		}
		previous := -1
		for _, id := range ids {
			pos := strings.Index(page, link(id))
			if pos <= previous {
				t.Fatalf("row %s missing or out of order", id)
			}
			previous = pos
		}
	}
	checkPrivate := func(page string) {
		t.Helper()
		for _, omitted := range []string{prompt, report, rawPath, "fixture-credential", "test/proposed-model", "exit_failed", "runner_closed"} {
			if strings.Contains(page, omitted) {
				t.Fatalf("homepage disclosed %q", omitted)
			}
		}
	}
	page := get("/")
	section := runSection(page)
	if !strings.Contains(page, link(pending.ID)) {
		t.Fatal("the pending proposal lost its own listing")
	}
	activePart, pastPart, ok := strings.Cut(section, "<h3>Past runs</h3>")
	if !ok {
		t.Fatal("past runs heading missing")
	}
	checkRows(activePart, active)
	checkRows(pastPart, past[:runHistoryPageSize]...)
	for _, want := range []string{"active-checkout", model, "<td>Running</td>", `<th scope="col">Reported spend</th>`, `<time datetime="` + workingAt.Format(time.RFC3339) + `">`} {
		if !strings.Contains(activePart, want) {
			t.Fatalf("active row missing %q", want)
		}
	}
	checkCells(activePart, active, "1h0m0s (running)", "Not reported")
	checkCells(pastPart, past[2], "Finished", "1s", "$1.25")
	checkCells(pastPart, failed, "Failed", "1s", "Not reported")
	checkCells(pastPart, unknown, "Launch unknown", "Unavailable", "Not reported")
	checkPrivate(page)
	older := "/?runs_before=" + past[runHistoryPageSize-1] + "#agent-runs"
	if !strings.Contains(section, `href="`+older+`">Older runs`) {
		t.Fatal("history link missing")
	}

	// A freshly completed run doesn't shift the boundary for an older page.
	finished(start.Add(45*time.Minute), approval.RunnerEvent{Kind: approval.RunnerFinished, Text: report})
	now = now.Add(2 * time.Second)
	olderPath := strings.TrimSuffix(older, "#agent-runs")
	olderPage := get(olderPath)
	section = runSection(olderPage)
	checkRows(section, append([]string{active}, past[runHistoryPageSize:]...)...)
	checkCells(section, active, "1h0m2s (running)", "Not reported")
	checkCells(section, past[len(past)-1], "1s", "$1.25")
	checkPrivate(olderPage)
	if !strings.Contains(section, `href="/#agent-runs">Most recent runs`) || strings.Contains(section, ">Older runs</a>") {
		t.Fatal("wrong navigation on the oldest page")
	}

	for _, path := range []string{"/", olderPath} {
		w := request(s, s.request("GET", path, nil))
		expectStatus(t, w, http.StatusUnauthorized)
		if b := w.Body.String(); !strings.Contains(b, "Sign in to Beacon") || strings.Contains(b, "Agent runs") ||
			strings.Contains(b, active) || strings.Contains(b, model) || strings.Contains(b, past[len(past)-1]) {
			t.Fatal("signed-out page disclosed run history")
		}
	}
	// The row leads to the ordinary proposal page, where the existing Stop control lives.
	s.SetActions(Actions{CanStopRun: func(id string) bool { return id == active }})
	if !strings.Contains(get("/p/"+active), `action="/stop-run"`) {
		t.Fatal("the active proposal lost its Stop control")
	}

	// A durable exec receipt can confirm launch after a restart, but recovery time isn't launch time.
	recoveryID, permit := begin("recovered-checkout", now.Add(-15*time.Minute))
	v, _, err := j.Get(recoveryID, now)
	must(t, err)
	dir := s.state
	must(t, os.MkdirAll(filepath.Join(dir, "runs", v.RunnerID), 0o700))
	must(t, approval.PersistRunExec(dir, v.RunnerID, 42, permit))
	must(t, j.Close())
	reopened, err := approval.OpenJournal(dir, now, "")
	must(t, err)
	t.Cleanup(func() { must(t, reopened.Close()) })
	must(t, reopened.RecoverRuns(now))
	s = New(s.origin, reopened, func() time.Time { return now })
	cookie = signIn(t, s)
	checkCells(runSection(get("/")), recoveryID, "Failed", "15m0s", "Not reported")
}

func TestRunRowDuration(t *testing.T) {
	for _, tc := range []struct {
		name    string
		elapsed time.Duration
		running bool
		want    string
	}{
		{"clock moves backwards", -time.Second, false, "Unavailable"},
		{"clock moves backwards while running", -time.Second, true, "Unavailable (running)"},
		{"under a second", 500 * time.Millisecond, false, "<1s"},
		{"under a second while running", 500 * time.Millisecond, true, "<1s (running)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			end := start.Add(tc.elapsed)
			rows := runRows([]approval.RunSummary{{LaunchedAt: start, At: end}}, end, tc.running)
			if got := rows[0].Duration; got != tc.want {
				t.Fatalf("duration = %q, want %q", got, tc.want)
			}
		})
	}
}
