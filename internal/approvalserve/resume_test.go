package approvalserve

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/supervisor"
	"github.com/CrossTerra/beacon/internal/testfixture/webauthntest"
)

// resumeCardForm reads the Resume interrupted runs card from Needs you: the runs it lists
// and the exact form it submits.
func resumeCardForm(b *browser) (string, url.Values) {
	b.t.Helper()
	_, page := b.request(http.MethodGet, "/", nil, 200)
	start := strings.Index(page, "<h2>Resume interrupted runs</h2>")
	if start < 0 {
		return "", nil
	}
	b.csrf = capture(b.t, page, `name="csrf" value="([a-zA-Z0-9_-]+)"`)
	if !strings.Contains(page, `<li class="pending-item" id="row-resume-runs">`) {
		b.t.Fatal("the resume card is an inline decision row; its batch review needs the full page")
	}
	card := page[start:]
	card = card[:strings.Index(card, "</form>")]
	form := url.Values{"csrf": {b.csrf}}
	for _, m := range regexp.MustCompile(`name="(id|listed)" value="([^"]+)"`).FindAllStringSubmatch(card, -1) {
		form.Add(m[1], m[2])
	}
	return card, form
}

// resumeProposals maps each resumed runner ID to Beacon's proposal for it.
func resumeProposals(t *testing.T, opts Options) map[string]approval.View {
	t.Helper()
	j, err := approval.OpenJournal(opts.StateDir, opts.Now(), "")
	must(t, err)
	defer j.Close()
	feed, err := j.Incoming(opts.Now())
	must(t, err)
	out := map[string]approval.View{}
	for _, item := range feed.Items {
		v, _, err := j.Get(item.ID, opts.Now())
		must(t, err)
		if v.BeaconResume {
			if _, dup := out[v.Params["continue"].(string)]; dup {
				t.Fatal("two resume proposals for one run")
			}
			out[v.Params["continue"].(string)] = v
		}
	}
	return out
}

func checkResumeProposal(t *testing.T, v approval.View, runner, checkout string) {
	t.Helper()
	want := approval.Object{"checkout": checkout, "model": "test/one", "prompt": approval.ResumePrompt, "continue": runner}
	if fmt.Sprint(v.Params) != fmt.Sprint(want) || v.Agent != approval.ResumeAgent || v.Peer != (approval.PeerLabel{}) ||
		!strings.Contains(v.Reason, runner) || v.ApprovalRequired || v.WindowEligible() || !v.BatchEligible() {
		t.Fatalf("unexpected resume proposal for %s: %+v", runner, v.Proposal)
	}
}

func TestServeResumesRunsAShutdownStopped(t *testing.T) {
	t.Parallel()
	opts, a, b := runOptions(t)
	enableRunContinuation(t, opts.StateDir)
	key, prf := registerFixturePasskey(t, opts.StateDir)
	runs := stopByShutdown(t, opts, key, prf, []string{"a", "b"}, []string{a, b})
	first, second := runs[0], runs[1]
	web, stop := signInBrowser(t, opts)
	card, form := resumeCardForm(&web)
	if !strings.Contains(card, first.Runner) || !strings.Contains(card, second.Runner) || !strings.Contains(card, approval.ResumePrompt) ||
		len(form["id"]) != 2 || len(form["listed"]) != 2 {
		t.Fatalf("Needs you did not list both interrupted runs: %s", card)
	}
	// Individual review keeps the interrupted run's model.
	_, detail := web.request(http.MethodGet, "/p/"+form["id"][0], nil, 200)
	if strings.Contains(detail, `name="model"`) {
		t.Fatal("individual review of a resume proposal offered a model choice")
	}
	web.request(http.MethodPost, "/freeze", url.Values{"csrf": {web.csrf}, "id": {form["id"][0]}, "model": {"test/two#high"}}, 400)
	// Resolution ends at the first failure and approves nothing.
	must(t, os.Rename(b, b+"-old"))
	must(t, os.MkdirAll(filepath.Join(b, ".git"), 0o700))
	must(t, os.WriteFile(filepath.Join(b, ".git", "HEAD"), []byte("ref: refs/heads/fixture\n"), 0o600))
	if _, page := web.request(http.MethodPost, "/freeze", form, 409); !strings.Contains(page, "continue_other_target") ||
		!strings.Contains(page, "Beacon closed this request") {
		t.Fatalf("a run whose checkout changed did not end the batch: %s", page)
	}
	// Approving cannot lift that refusal, so the run is closed as refused, not left waiting on a passkey.
	ids := form["id"]
	answer, err := actsocket.Call(t.Context(), opts.StateDir, approval.Object{"op": "get", "id": ids[1]}, 0)
	must(t, err)
	if !strings.Contains(string(answer), `"status":"refused"`) {
		t.Fatalf("the refused resume proposal was not closed: %s", answer)
	}
	// A run closed after the card rendered is not approved with the others.
	web.request(http.MethodPost, "/freeze", form, 409)
	card, form = resumeCardForm(&web)
	if !strings.Contains(card, first.Runner) || strings.Contains(card, second.Runner) || len(form["id"]) != 1 || form["id"][0] != ids[0] {
		t.Fatalf("the card did not drop the withdrawn run: %s", card)
	}
	_, page := web.request(http.MethodPost, "/freeze", form, 200)
	if !strings.Contains(page, "continues "+first.Runner) || strings.Contains(page, fixtureOpenCodeSession) {
		t.Fatalf("review did not show the continued run: %s", page)
	}
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	call := waitInvocation(t, a)
	want := []string{"run", "--standalone", "--format", "json", "--auto", "--model", "test/one", "--session", fixtureOpenCodeSession}
	if !slices.Equal(call.Args, want) || call.Prompt != approval.ResumePrompt || call.Cwd != a {
		t.Fatalf("the resumed run did not use the journal's session and the fixed prompt: %+v", call)
	}
	if _, err := os.Stat(filepath.Join(b, "invocation")); err == nil {
		t.Fatal("the withdrawn run launched")
	}
	must(t, os.WriteFile(filepath.Join(a, "finish"), nil, 0o600))
	web.waitFor(ids[0], "runner_closed")
	stop()

	resumes := resumeProposals(t, opts)
	if len(resumes) != 2 {
		t.Fatalf("want one resume proposal per interrupted run, got %d", len(resumes))
	}
	checkResumeProposal(t, resumes[first.Runner], first.Runner, "a")
	checkResumeProposal(t, resumes[second.Runner], second.Runner, "b")
	if resumes[first.Runner].Status != "executed" || resumes[second.Runner].Status != approval.RunRefused || resumes[second.Runner].TransitionReason != "continue_other_target" {
		t.Fatalf("wrong outcomes: %s, %s", resumes[first.Runner].Status, resumes[second.Runner].Status)
	}
}

// crashedRun records, with the service stopped, a confirmed launch a service crash left
// with no recorded outcome, and its retained output with an OpenCode session.
func crashedRun(t *testing.T, opts Options, checkout, path string) string {
	t.Helper()
	j, err := approval.OpenJournal(opts.StateDir, opts.Now(), "")
	must(t, err)
	defer j.Close()
	pin, err := supervisor.PinDirectory(path)
	must(t, err)
	id := fmt.Sprintf("vol:%d/inode:%d", pin.Device, pin.Inode)
	must(t, pin.Close())
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture",
		Params: approval.Object{"checkout": checkout, "prompt": "original brief", "model": "test/one"}}, approval.PeerLabel{}, opts.Now())
	must(t, err)
	f, err := approval.Freeze(p, approval.Binding{Account: "macos:user:fixture",
		Destination: approval.Object{"checkout_id": id, "branch": "fixture"}}, "")
	must(t, err)
	must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture-assertion"), nil, opts.Now()))
	_, err = j.StartAsserted(p.ID, opts.Now())
	must(t, err)
	_, err = j.ClaimRunDispatch(p.ID, 42, opts.Now())
	must(t, err)
	must(t, j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply"}, opts.Now()))
	must(t, j.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerWorking}, opts.Now()))
	dir := filepath.Join(opts.StateDir, "runs", p.RunnerID)
	must(t, os.MkdirAll(dir, 0o700))
	must(t, os.WriteFile(filepath.Join(dir, "output"), []byte(`{"type":"step_start","sessionID":"`+fixtureOpenCodeSession+`"}`+"\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "errors"), nil, 0o600))
	return p.RunnerID
}

func TestServeNeverResumesRunsACrashLeft(t *testing.T) {
	t.Parallel()
	opts, a, _ := runOptions(t)
	enableRunContinuation(t, opts.StateDir)
	key, prf := registerFixturePasskey(t, opts.StateDir)
	runner := crashedRun(t, opts, "a", a)
	web, stop := signInBrowser(t, opts)
	if card, _ := resumeCardForm(&web); card != "" {
		t.Fatalf("a run the startup sweep closed after a crash was offered: %s", card)
	}
	// An ordinary continue proposal can still pick it up.
	next := proposeContinuation(t, opts.StateDir, "a", "", runner)
	web.runCSRF(next)
	web.request(http.MethodPost, "/approve", web.form(key, prf, web.freezeRun(next, "", 200)), 200)
	if call := waitInvocation(t, a); !slices.Contains(call.Args, fixtureOpenCodeSession) {
		t.Fatalf("the ordinary continuation did not resume the session: %+v", call)
	}
	must(t, os.WriteFile(filepath.Join(a, "finish"), nil, 0o600))
	web.waitFor(next.ID, "runner_closed")
	stop()
	if resumes := resumeProposals(t, opts); len(resumes) != 0 {
		t.Fatalf("Beacon proposed to resume a crashed run: %d", len(resumes))
	}
}

// stopByShutdown launches, in order, runs that report their session at once, then stops
// the service while they are still working.
func stopByShutdown(t *testing.T, opts Options, key *webauthntest.Key, prf []byte, checkouts, paths []string) []runProposal {
	t.Helper()
	web, stop := signInBrowser(t, opts)
	var out []runProposal
	for i, checkout := range checkouts {
		p := proposeRun(t, opts.StateDir, checkout, earlySessionPrompt+" in "+checkout)
		web.runCSRF(p)
		web.request(http.MethodPost, "/approve", web.form(key, prf, web.freezeRun(p, "", 200)), 200)
		waitInvocation(t, paths[i])
		out = append(out, p)
	}
	stop()
	for _, path := range paths {
		must(t, os.Remove(filepath.Join(path, "invocation")))
	}
	return out
}

func TestServeResumeCardListsOneRunPerCheckout(t *testing.T) {
	t.Parallel()
	opts, a, b := runOptions(t)
	enableRunContinuation(t, opts.StateDir)
	key, prf := registerFixturePasskey(t, opts.StateDir)
	first := stopByShutdown(t, opts, key, prf, []string{"a", "b"}, []string{a, b})
	// Before the older proposal for a is decided, another run in the same directory is stopped.
	newer := stopByShutdown(t, opts, key, prf, []string{"alias"}, []string{a})[0]
	web, stop := signInBrowser(t, opts)
	defer stop()
	card, form := resumeCardForm(&web)
	if !strings.Contains(card, first[0].Runner) || !strings.Contains(card, first[1].Runner) || strings.Contains(card, newer.Runner) || len(form["id"]) != 2 {
		t.Fatalf("the card did not list only the oldest run per checkout: %s", card)
	}
	if _, home := web.request(http.MethodGet, "/", nil, 200); !strings.Contains(home, "Run an agent · alias") {
		t.Fatal("the newer resume proposal is not an ordinary row")
	}
	_, page := web.request(http.MethodPost, "/freeze", form, 200)
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	for _, path := range []string{a, b} {
		if call := waitInvocation(t, path); call.Prompt != approval.ResumePrompt {
			t.Fatalf("a listed run did not launch: %+v", call)
		}
	}
}

func TestServeDoesNotResumeRunsThatEndedBeforeShutdown(t *testing.T) {
	t.Parallel()
	opts, a, b := runOptions(t)
	enableRunContinuation(t, opts.StateDir)
	key, prf := registerFixturePasskey(t, opts.StateDir)
	web, stop := signInBrowser(t, opts)
	finished := proposeRun(t, opts.StateDir, "a", earlySessionPrompt+" then finish")
	stopped := proposeRun(t, opts.StateDir, "b", earlySessionPrompt+" then stop")
	for i, p := range []runProposal{finished, stopped} {
		web.runCSRF(p)
		web.request(http.MethodPost, "/approve", web.form(key, prf, web.freezeRun(p, "", 200)), 200)
		waitInvocation(t, []string{a, b}[i])
	}
	must(t, os.WriteFile(filepath.Join(a, "finish"), nil, 0o600))
	web.waitFor(finished.ID, "runner_closed")
	web.waitFor(stopped.ID, "Stop run")
	web.request(http.MethodPost, "/stop-run", url.Values{"id": {stopped.ID}, "csrf": {web.csrf}}, 303)
	web.waitFor(stopped.ID, "runner_closed")
	stop()
	web, stop = signInBrowser(t, opts)
	if card, _ := resumeCardForm(&web); card != "" {
		t.Fatalf("a run that ended before shutdown was offered: %s", card)
	}
	stop()
	if resumes := resumeProposals(t, opts); len(resumes) != 0 {
		t.Fatalf("Beacon proposed to resume a run that ended before shutdown: %d", len(resumes))
	}
}

func TestServeDoesNotResumeRunsAnUnplannedStopEnded(t *testing.T) {
	t.Parallel()
	opts, a, _ := runOptions(t)
	enableRunContinuation(t, opts.StateDir)
	key, prf := registerFixturePasskey(t, opts.StateDir)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	failing := opts
	failing.ListenReview = func() ([]net.Listener, error) { return []net.Listener{l}, nil }
	done := make(chan error, 1)
	go func() { done <- Run(t.Context(), failing) }()
	web := openBrowser(t, opts, "http://"+l.Addr().String())
	p := proposeRun(t, opts.StateDir, "a", earlySessionPrompt+" before a failure")
	web.runCSRF(p)
	web.request(http.MethodPost, "/approve", web.form(key, prf, web.freezeRun(p, "", 200)), 200)
	waitInvocation(t, a)
	// A failed task ends the service without its graceful shutdown; the reaper still drains.
	must(t, l.Close())
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the service reported a clean stop after a failed task")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the service did not stop after a failed task")
	}
	must(t, os.Remove(filepath.Join(a, "invocation")))
	web, stop := signInBrowser(t, opts)
	if card, _ := resumeCardForm(&web); card != "" {
		t.Fatalf("a run an unplanned drain stopped was offered: %s", card)
	}
	stop()
	if resumes := resumeProposals(t, opts); len(resumes) != 0 {
		t.Fatalf("Beacon proposed to resume a run an unplanned drain stopped: %d", len(resumes))
	}
	j, err := approval.OpenJournal(opts.StateDir, opts.Now(), "")
	must(t, err)
	defer j.Close()
	v, _, err := j.Get(p.ID, opts.Now())
	must(t, err)
	if v.RunOutcome.Error != approval.RunStoppedAtQuit || v.RunOutcome.Restart {
		t.Fatalf("the drain did not record the usual outcome without the mark: %+v", v.RunOutcome)
	}
}
