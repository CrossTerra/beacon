package approvalserve

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

// resumeCardForm reads the Resume interrupted runs card from Needs you: the runs it lists
// and the exact form it submits.
func resumeCardForm(b *browser) (string, url.Values) {
	b.t.Helper()
	_, page := b.request(http.MethodGet, "/", nil, 200)
	b.csrf = capture(b.t, page, `name="csrf" value="([a-zA-Z0-9_-]+)"`)
	start := strings.Index(page, "<h2>Resume interrupted runs</h2>")
	if start < 0 {
		return "", nil
	}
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
	web, stop := signInBrowser(t, opts)
	first := proposeRun(t, opts.StateDir, "a", earlySessionPrompt+" in a")
	second := proposeRun(t, opts.StateDir, "b", earlySessionPrompt+" in b")
	for i, p := range []runProposal{first, second} {
		web.runCSRF(p)
		web.request(http.MethodPost, "/approve", web.form(key, prf, web.freezeRun(p, "", 200)), 200)
		waitInvocation(t, []string{a, b}[i])
	}
	stop() // both runs are still working: shutdown cleanup stops them
	for _, dir := range []string{a, b} {
		must(t, os.Remove(filepath.Join(dir, "invocation")))
	}
	for _, p := range []runProposal{first, second} {
		if _, err := os.Stat(filepath.Join(opts.StateDir, "runs", p.Runner, "stop.receipt")); err != nil {
			t.Fatalf("the reaper did not record that it stopped %s: %v", p.Runner, err)
		}
	}

	web, stop = signInBrowser(t, opts)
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
	if _, page := web.request(http.MethodPost, "/freeze", form, 409); !strings.Contains(page, "continue_other_target") {
		t.Fatalf("a run whose checkout changed did not end the batch: %s", page)
	}
	// A run withdrawn after the card rendered is not approved with the others.
	ids := form["id"]
	answer, err := actsocket.Call(t.Context(), opts.StateDir, approval.Object{"op": "withdraw", "id": ids[1]}, 0)
	must(t, err)
	if !strings.Contains(string(answer), `"withdrawn"`) {
		t.Fatalf("could not withdraw the resume proposal: %s", answer)
	}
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
	if resumes[first.Runner].Status != "executed" || resumes[second.Runner].Status != "withdrawn" {
		t.Fatalf("wrong outcomes: %s, %s", resumes[first.Runner].Status, resumes[second.Runner].Status)
	}
}

// crashedRun records, with the service stopped, a confirmed launch the service's crash left
// with no recorded outcome, and its retained output. stopReceipt says whether the reaper's
// drain recorded that it stopped the run, as it does before TERM.
func crashedRun(t *testing.T, opts Options, checkout, path string, stopReceipt bool) string {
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
	if stopReceipt {
		must(t, approval.PersistRunStop(opts.StateDir, p.RunnerID, 42))
	}
	return p.RunnerID
}

func TestServeResumesRunsTheStartupSweepFound(t *testing.T) {
	t.Parallel()
	opts, a, b := runOptions(t)
	enableRunContinuation(t, opts.StateDir)
	key, prf := registerFixturePasskey(t, opts.StateDir)
	runners := []string{crashedRun(t, opts, "a", a, true), crashedRun(t, opts, "b", b, true)}
	// The leader ended on its own before the crash: no stop receipt, so its cause is unknown.
	unknown := crashedRun(t, opts, "alias", a, false)

	web, stop := signInBrowser(t, opts)
	card, form := resumeCardForm(&web)
	if !strings.Contains(card, runners[0]) || !strings.Contains(card, runners[1]) || strings.Contains(card, unknown) || len(form["id"]) != 2 {
		t.Fatalf("Needs you did not list exactly the runs the service stopped: %s", card)
	}
	_, page := web.request(http.MethodPost, "/freeze", form, 200)
	if !strings.Contains(page, "continues "+runners[0]) || !strings.Contains(page, "continues "+runners[1]) {
		t.Fatalf("the batch review did not show both continued runs: %s", page)
	}
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	for _, path := range []string{a, b} {
		call := waitInvocation(t, path)
		want := []string{"run", "--standalone", "--format", "json", "--auto", "--model", "test/one", "--session", fixtureOpenCodeSession}
		if !slices.Equal(call.Args, want) || call.Prompt != approval.ResumePrompt || call.Cwd != path {
			t.Fatalf("a resumed run did not use the journal's session and the fixed prompt: %+v", call)
		}
	}
	for _, id := range form["id"] {
		web.waitFor(id, "Stop run")
	}
	stop() // stops the resumed runs, which captured no session of their own

	web, stop = signInBrowser(t, opts)
	if card, _ := resumeCardForm(&web); card != "" {
		t.Fatalf("a second restart offered the runs again: %s", card)
	}
	stop()
	resumes := resumeProposals(t, opts)
	if _, offered := resumes[unknown]; len(resumes) != 2 || offered {
		t.Fatalf("want exactly one resume proposal per run the service stopped, got %d", len(resumes))
	}
	for i, runner := range runners {
		v := resumes[runner]
		checkResumeProposal(t, v, runner, []string{"a", "b"}[i])
		if v.Status != "executed" || v.Frozen == nil || v.Frozen.Params["prompt"] != approval.ResumePrompt {
			t.Fatalf("the batch did not launch exactly the listed run: %s", v.Status)
		}
	}
}

func TestServeResumeCardListsOneRunPerCheckout(t *testing.T) {
	t.Parallel()
	opts, a, b := runOptions(t)
	enableRunContinuation(t, opts.StateDir)
	key, prf := registerFixturePasskey(t, opts.StateDir)
	older := crashedRun(t, opts, "a", a, true)
	other := crashedRun(t, opts, "b", b, true)
	_, stop := signInBrowser(t, opts)
	stop()
	// Before the older proposal is decided, another run in the same directory is stopped.
	newer := crashedRun(t, opts, "alias", a, true)
	web, stop := signInBrowser(t, opts)
	defer stop()
	card, form := resumeCardForm(&web)
	if !strings.Contains(card, older) || !strings.Contains(card, other) || strings.Contains(card, newer) || len(form["id"]) != 2 {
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
