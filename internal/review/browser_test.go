package review

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/chromedp/cdproto"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
)

// TestBrowserRegistersThroughThePageCSP drives Chrome's virtual authenticator
// through /passkeys/new. The ceremony posts with fetch, so this fails if
// connect-src does not allow 'self'.
func TestBrowserRegistersThroughThePageCSP(t *testing.T) {
	dir := filepath.Join(privateTempDir(t), "state")
	code, err := passkey.Issue(dir, time.Now())
	must(t, err)
	j, err := approval.OpenJournal(dir, time.Now(), "")
	must(t, err)
	t.Cleanup(func() { j.Close() })
	s := New(makeOrigin(t, tailOrigin, login), j, time.Now)
	s.SetState(dir)
	s.SetResolver(windowBinding)
	s.mac = true // Exercise the window path with fixture state on both CI platforms.
	s.actions.ApproveWindow = func(items []approval.Frozen, cred, challenge, _ []byte, _ []io.Closer, grant approval.WindowGrant) error {
		hash, active, err := approval.PasskeyVault(dir)
		if err != nil || !active || len(hash) != 32 || len(items) != 0 {
			return errors.New("expected an active fixture enrollment and an empty window sheet")
		}
		return j.ApproveWindow(items, cred, challenge, s.now(), grant, nil, approval.WindowGuard{
			VaultHash: [32]byte(hash), Changed: func() approval.WindowEnd { return "" }, Bindings: map[approval.Action]bool{approval.Post: true},
		})
	}
	propose := func(individual bool, peer approval.PeerLabel, at time.Time) approval.Proposal {
		p, err := j.Add(approval.Request{Type: approval.Post, Agent: "fixture", Reason: "Browser fixture.", ApprovalRequired: individual, Params: approval.Object{
			"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "Read the exact frozen text.",
		}}, peer, at)
		must(t, err)
		return p
	}
	reports := make(reportLines, 4)
	s.SetDiagnostics(reports)
	// Map the canonical test origin to an ephemeral listener, never to the
	// port used by an installed Beacon.
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set(tailLogin, login)
		s.ServeHTTP(w, r)
	}))
	t.Cleanup(fixture.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", "new"),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("no-proxy-server", true),
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.Flag("host-resolver-rules", "MAP "+s.origin.Host()+" "+fixture.Listener.Addr().String()+", MAP * ~NOTFOUND"),
		chromedp.WSURLReadTimeout(60*time.Second),
	)
	if chrome := os.Getenv("BEACON_TEST_CHROME"); chrome != "" {
		opts = append(opts, chromedp.ExecPath(chrome))
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(ctx, opts...)
	defer allocCancel()
	taskCtx, taskCancel := chromedp.NewContext(allocCtx, chromedp.WithLogf(func(string, ...any) {}))
	defer taskCancel()
	if err := chromedp.Run(taskCtx, chromedp.ActionFunc(addVirtualAuthenticator)); err != nil {
		t.Fatal(err)
	}
	must(t, chromedp.Run(taskCtx, chromedp.Navigate(tailOrigin+"/sign-in")))
	must(t, waitFor(taskCtx, `document.body.textContent.includes("No passkey is enrolled") && !document.getElementById("sign-in-go")`))
	if err := chromedp.Run(taskCtx, chromedp.Navigate(tailOrigin+"/passkeys/new")); err != nil {
		t.Fatal(err)
	}
	if err := waitFor(taskCtx, `document.querySelector('form[action="/passkeys/new"]') && document.querySelector('form[action="/passkeys/new"]').dataset.bound === "1"`); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Run(taskCtx, chromedp.ActionFunc(func(ctx context.Context) error {
		_, _, err := runtime.Evaluate(`document.querySelector('input[name=code]').value = ` + strconv.Quote(code) + `; document.querySelector('form[action="/passkeys/new"] button').click()`).WithUserGesture(true).Do(ctx)
		return err
	})); err != nil {
		t.Fatal(err)
	}
	// The replacement document can contain the button before its external script runs.
	// Wait for the diagnostics rendered by that script; it binds the click handler in the same task.
	if err := waitFor(taskCtx, `document.getElementById("ceremony-go") !== null &&
		document.getElementById("ceremony-error").textContent.includes(navigator.userAgent)`); err != nil {
		t.Fatal(err)
	}
	click := func(before string) {
		t.Helper()
		must(t, chromedp.Run(taskCtx, chromedp.ActionFunc(func(ctx context.Context) error {
			_, _, err := runtime.Evaluate(before + `document.getElementById("ceremony-go").click()`).WithUserGesture(true).Do(ctx)
			return err
		})))
	}
	checkFailure := func(text, reason string) {
		t.Helper()
		must(t, waitFor(taskCtx, `document.getElementById("ceremony-error").textContent.includes(`+strconv.Quote(text)+`) &&
			document.getElementById("ceremony-error").textContent.includes(navigator.userAgent) &&
			document.getElementById("ceremony-error").childElementCount === 0`))
		select {
		case line := <-reports:
			if strings.TrimSpace(line) != "passkey.register.failed reason="+reason {
				t.Fatal("browser diagnostics did not report only the fixed reason")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("browser diagnostic did not reach the service")
		}
	}
	click(`(function () {
		const create = navigator.credentials.create;
		navigator.credentials.create = function () {
			navigator.credentials.create = create;
			throw new DOMException("<b>fixture browser error</b>", "NotAllowedError");
		};
	})();`)
	checkFailure("NotAllowedError: <b>fixture browser error</b>", "NotAllowedError")
	click(`(function () {
		const create = navigator.credentials.create, get = navigator.credentials.get;
		navigator.credentials.create = function () {
			navigator.credentials.create = create;
			return Promise.resolve({rawId: new Uint8Array(16), getClientExtensionResults: () => ({prf: {enabled: true}})});
		};
		navigator.credentials.get = function () {
			navigator.credentials.get = get;
			return Promise.resolve({getClientExtensionResults: () => ({})});
		};
	})();`)
	checkFailure("PRF available: yes · PRF returned: no", "prf_missing")
	click("")
	if err := waitFor(taskCtx, `document.getElementById("registered") !== null`); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "passkeys.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "write-vault.json")); err != nil {
		t.Fatal(err)
	}

	cookie := signIn(t, s)
	must(t, chromedp.Run(taskCtx, network.SetCookie(cookie.Name, cookie.Value).WithURL(tailOrigin).WithSecure(true),
		chromedp.Navigate(tailOrigin+"/"), chromedp.Click(`[data-approve-all] button`, chromedp.ByQuery)))
	must(t, waitFor(taskCtx, `document.querySelector('#ceremony-form[action="/window/approve"]') &&
		document.querySelector('#ceremony-error').textContent.includes(navigator.userAgent)`))
	click("")
	must(t, waitFor(taskCtx, `document.querySelector('h1')?.textContent === 'Approval recorded'`))
	window, err := j.Window(s.now())
	must(t, err)
	if window == nil || window.Uses != 0 || window.HourlyStarts != 0 {
		t.Fatalf("expected an unused open window, got %+v", window)
	}
	peer := approval.PeerLabel{Window: &approval.WindowPeer{Sequence: window.Sequence, PID: 20, PIDVersion: 2, UniqueID: 3,
		AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{5, 6}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}
	// Leave the covered proposal pending, as if it is waiting for dispatch. The
	// other two would be covered with the same peer evidence but opt out.
	first := propose(true, peer, s.now())
	second := propose(true, peer, first.ProposedAt.Add(time.Millisecond))
	covered := propose(false, peer, first.ProposedAt.Add(2*time.Millisecond))
	w := rowPost(s, cookie, "/freeze", url.Values{"id": {covered.ID}, "version": {strconv.FormatInt(covered.Version, 10)}, "from": {"needs-you"}}, true)
	expectStatus(t, w, http.StatusConflict)
	assertContains(t, w.Body.String(), "covered by approve-all")
	assertOutputOmits(t, w.Body.String(), "data-row-fragment")
	coveredRow := "#row-" + covered.ID
	must(t, chromedp.Run(taskCtx, chromedp.Navigate(tailOrigin+"/"), chromedp.Click(coveredRow+" summary", chromedp.ByQuery)))
	must(t, waitFor(taskCtx, `document.querySelector('`+coveredRow+` details')?.open &&
		document.querySelector('`+coveredRow+` [data-row-content]').textContent.includes('Covered by approve-all.') &&
		!document.querySelector('`+coveredRow+` form[action="/freeze"]')`))
	must(t, chromedp.Run(taskCtx, chromedp.Click(coveredRow+" summary", chromedp.ByQuery)))
	row, next := "#row-"+first.ID, "#row-"+second.ID
	must(t, chromedp.Run(taskCtx, chromedp.Focus(row+" summary", chromedp.ByQuery), chromedp.KeyEvent("\r")))
	must(t, waitFor(taskCtx, `document.querySelector('`+row+` details')?.open && !document.querySelector('[data-row-fragment]')`))
	freeze := func(which string) {
		t.Helper()
		must(t, chromedp.Run(taskCtx, chromedp.Click(which+` form[action="/freeze"] button`, chromedp.ByQuery)))
		must(t, waitFor(taskCtx, `document.activeElement.matches('`+which+` [data-review-heading]') &&
			document.querySelector('`+which+` [data-row-fragment]').textContent.includes('Read the exact frozen text.') &&
			!document.querySelector('`+which+` #ceremony-error, `+which+` noscript')`))
	}
	freeze(row)
	// Capture only the long review timeout, then let the production callback
	// fire on demand rather than waiting two minutes of wall time.
	must(t, chromedp.Run(taskCtx, chromedp.Evaluate(`{
		const schedule = window.setTimeout;
		window.setTimeout = function (callback, delay, ...args) {
			const id = schedule.call(window, callback, delay, ...args);
			if (delay >= 100000 && delay <= 120000) {
				window.setTimeout = schedule;
				window.expireFixtureReview = () => { clearTimeout(id); callback(...args); };
			}
			return id;
		};
	}`, nil), chromedp.Click(next+" summary", chromedp.ByQuery)))
	freeze(next)
	must(t, waitFor(taskCtx, `!!document.querySelector('`+row+` [role=alert]')?.textContent.includes('replaced') &&
		!document.querySelector('`+row+` #ceremony-go') && document.activeElement.matches('`+next+` [data-review-heading]')`))
	must(t, chromedp.Run(taskCtx, chromedp.Evaluate(`window.expireFixtureReview()`, nil)))
	must(t, waitFor(taskCtx, `document.activeElement.matches('`+next+` [role=alert]') && document.activeElement.textContent.includes('expired') &&
		!document.querySelector('`+next+` #ceremony-go') && document.querySelector('`+next+` button[aria-describedby="'+document.activeElement.id+'"]')?.textContent === 'Review again'`))
	must(t, chromedp.Run(taskCtx, chromedp.Click(row+` [data-row-content] button`, chromedp.ByQuery)))
	freeze(row)
	must(t, chromedp.Run(taskCtx, chromedp.Evaluate(`{
		const get = navigator.credentials.get;
		navigator.credentials.get = function () { navigator.credentials.get = get; throw new DOMException('Cancelled', 'NotAllowedError'); };
		document.querySelector('#ceremony-go').click();
	}`, nil)))
	must(t, waitFor(taskCtx, `document.activeElement.getAttribute('role') === 'alert' && document.activeElement.textContent.includes('cancelled') &&
		document.querySelector('#ceremony-go').getAttribute('aria-describedby') === document.activeElement.id`))
	click("")
	must(t, waitFor(taskCtx, `!!document.querySelector('`+row+` [role=status]')?.textContent.includes('Approval recorded') &&
		!document.querySelector('`+row+` [role=status]').textContent.includes('executed') && document.activeElement.matches('`+next+` summary')`))
	view, _, err := j.Get(first.ID, s.now())
	must(t, err)
	if view.Status != "approved" || view.WindowSequence != 0 {
		t.Fatalf("row approval recorded %s, window = %d", view.Status, view.WindowSequence)
	}
	after, err := j.Window(s.now())
	must(t, err)
	if after == nil || after.Sequence != window.Sequence || after.Uses != window.Uses || after.HourlyStarts != window.HourlyStarts {
		t.Fatalf("individual approval changed the window: before %+v, after %+v", window, after)
	}

	// Without enhancement, the ordinary forms still navigate through the full
	// page or return to Needs you, without making any provider request on open.
	must(t, chromedp.Run(taskCtx, emulation.SetScriptExecutionDisabled(true), chromedp.Navigate(tailOrigin+"/"),
		chromedp.Click(next+" summary", chromedp.ByQuery), chromedp.Click(next+` form[action="/freeze"] button`, chromedp.ByQuery)))
	must(t, waitFor(taskCtx, `location.pathname === '/freeze' && document.body.textContent.includes('The passkey API is only reachable from script.')`))
	must(t, chromedp.Run(taskCtx, chromedp.Navigate(tailOrigin+"/"),
		chromedp.Click(next+" summary", chromedp.ByQuery), chromedp.Click(next+` form[action="/decline"] button`, chromedp.ByQuery)))
	must(t, waitFor(taskCtx, `location.pathname === '/' && location.hash === '#needs-you'`))
	view, _, err = j.Get(second.ID, s.now())
	must(t, err)
	if view.Status != "declined" {
		t.Fatalf("no-script decline recorded %s", view.Status)
	}
}

// Use an ephemeral TLS listener with Chrome's host mapping. Never use the
// installed service's port or contact a real tailnet host.
func TestBrowserPasskeySignInThroughPageCSP(t *testing.T) {
	const landingHost = "landing.example.test"
	s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, tailOrigin, login), time.Now)
	must(t, os.Remove(filepath.Join(s.state, "write-vault.json")))
	draft := approval.PlaybookDraft{ID: "evt_01m0000000e008000000000001", Scope: approval.PlaybookOrg,
		Proposer: "act_01m0000000e008000000000001", Hash: "sha256:" + strings.Repeat("0", 64)}
	read := func(context.Context, string, []string) ([]approval.PlaybookDraft, error) {
		return []approval.PlaybookDraft{draft}, nil
	}
	decisions := make(chan approval.FrozenPlaybookDecision, 1)
	s.SetPlaybook(Playbook{
		Inbox: func() (approval.PlaybookInbox, bool) {
			return approval.PlaybookInbox{Asks: []approval.PlaybookAsk{{ID: draft.ID, Scope: draft.Scope, Proposer: draft.Proposer}}, OwnDrafts: []approval.PlaybookOwnDraft{}}, true
		},
		Capability: func(string) string { return "" }, Preview: read, Drafts: read,
		Decide: func(f approval.FrozenPlaybookDecision, _ string, _ []byte, _ time.Time) approval.PlaybookDecisionResult {
			decisions <- f
			return approval.PlaybookDecisionResult{Result: approval.PlaybookDecided}
		},
	})
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == landingHost {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte(`<a id="enter" href="` + tailOrigin + `/?fixture=return">Review</a>`))
			return
		}
		r.Header.Set(tailLogin, login)
		s.ServeHTTP(w, r)
	}))
	t.Cleanup(fixture.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	addr := fixture.Listener.Addr().String()
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", "new"), chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-dev-shm-usage", true), chromedp.Flag("no-proxy-server", true),
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.Flag("host-resolver-rules", "MAP "+s.origin.Host()+" "+addr+", MAP "+landingHost+" "+addr+", MAP * ~NOTFOUND"),
	)
	if chrome := os.Getenv("BEACON_TEST_CHROME"); chrome != "" {
		opts = append(opts, chromedp.ExecPath(chrome))
	}
	allocCtx, stopBrowser := chromedp.NewExecAllocator(ctx, opts...)
	defer stopBrowser()
	taskCtx, stopTab := chromedp.NewContext(allocCtx, chromedp.WithLogf(func(string, ...any) {}))
	defer stopTab()
	// Chrome's virtual credential and the enrolled soft fixture share one key.
	privateKey, err := key.PrivateKeyPKCS8()
	must(t, err)
	var disableWebAuthn page.ScriptIdentifier
	must(t, chromedp.Run(taskCtx, chromedp.ActionFunc(func(ctx context.Context) error {
		var err error
		disableWebAuthn, err = page.AddScriptToEvaluateOnNewDocument(`Object.defineProperty(window, "PublicKeyCredential", {value: undefined});`).Do(ctx)
		if err != nil {
			return err
		}
		if err := webauthn.Enable().Do(ctx); err != nil {
			return err
		}
		id, err := webauthn.AddVirtualAuthenticator(&webauthn.VirtualAuthenticatorOptions{
			Protocol: webauthn.AuthenticatorProtocolCtap2, Transport: webauthn.AuthenticatorTransportInternal,
			HasResidentKey: true, HasUserVerification: true, IsUserVerified: true, AutomaticPresenceSimulation: true,
		}).Do(ctx)
		if err != nil {
			return err
		}
		return webauthn.AddCredential(id, &webauthn.Credential{
			CredentialID: base64.StdEncoding.EncodeToString(key.ID), RpID: s.origin.Host(), PrivateKey: base64.StdEncoding.EncodeToString(privateKey),
		}).Do(ctx)
	})))
	must(t, chromedp.Run(taskCtx, chromedp.Navigate("https://"+landingHost), chromedp.Click("#enter", chromedp.ByQuery)))
	must(t, waitFor(taskCtx, `document.querySelector("main a")?.textContent === "Continue" && !document.getElementById("sign-in-options")`))
	must(t, chromedp.Run(taskCtx, chromedp.Click("main a", chromedp.ByQuery)))
	must(t, waitFor(taskCtx, `document.getElementById("sign-in-go")?.hidden === true &&
		document.getElementById("sign-in-unavailable")?.hidden === false && document.body.textContent.includes("beacon open")`))
	must(t, chromedp.Run(taskCtx, page.RemoveScriptToEvaluateOnNewDocument(disableWebAuthn), chromedp.Reload()))
	must(t, waitFor(taskCtx, `document.getElementById("sign-in-go")?.hidden === false`))
	must(t, chromedp.Run(taskCtx, chromedp.ActionFunc(func(ctx context.Context) error {
		_, _, err := runtime.Evaluate(`
			const get = navigator.credentials.get.bind(navigator.credentials);
			navigator.credentials.get = function (opts) {
				if ('extensions' in opts.publicKey || opts.publicKey.userVerification !== 'required') throw new Error('unexpected assertion options');
				return get(opts);
			};
			document.getElementById("sign-in-go").click();`).WithUserGesture(true).Do(ctx)
		return err
	})))
	must(t, waitFor(taskCtx, `location.search === "?fixture=return" && document.body.textContent.includes("Needs you") && !document.getElementById("sign-in-go")`))
	// The same checkbox drives both actions, but a decline must not transmit
	// the checked publish-only source field. This uses actual form submission.
	prepareDecline := func() {
		t.Helper()
		must(t, chromedp.Run(taskCtx, chromedp.Navigate(tailOrigin+"/playbook/org"),
			chromedp.WaitVisible("#playbook-decline button", chromedp.ByQuery),
			chromedp.Click(`input[form="playbook-select"][name="selected"]`, chromedp.ByQuery), chromedp.Click(`input[form="playbook-select"][name="read"]`, chromedp.ByQuery),
			chromedp.SendKeys(`#playbook-decline textarea[name="reason"]`, "Public fixture reason", chromedp.ByQuery),
			chromedp.Click("#playbook-decline button", chromedp.ByQuery)))
		must(t, waitFor(taskCtx, `document.getElementById("playbook-go")?.hidden === false && document.body.textContent.includes("Public fixture reason")`))
	}
	for _, name := range []string{"NotSupportedError", "SecurityError"} {
		prepareDecline()
		must(t, chromedp.Run(taskCtx, chromedp.Evaluate(`navigator.credentials.get = () => Promise.reject(new DOMException('Fixture', `+strconv.Quote(name)+`))`, nil),
			chromedp.Click("#playbook-go", chromedp.ByQuery)))
		must(t, waitFor(taskCtx, `document.querySelector('#playbook-go')?.hidden === true && document.querySelector('#playbook-status').hidden &&
			!document.querySelector('#playbook-unavailable').hidden && document.querySelector('#playbook-unavailable').textContent.includes('Passkey confirmation is unavailable')`))
	}
	if len(decisions) != 0 {
		t.Fatal("unavailable passkey made a decision")
	}
	prepareDecline()
	must(t, chromedp.Run(taskCtx, chromedp.Click("#playbook-go", chromedp.ByQuery)))
	must(t, waitFor(taskCtx, `document.body.textContent.includes("The server declined the selected drafts.")`))
	select {
	case f := <-decisions:
		if f.Kind() != approval.PlaybookDecline || f.Reason() != "Public fixture reason" || len(f.Refs()) != 1 || f.Refs()[0] != draft.Ref() {
			t.Fatal("browser did not bind the expected decline")
		}
	default:
		t.Fatal("browser showed success without making a decision")
	}
}

func TestBrowserReviewRefresh(t *testing.T) {
	s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, tailOrigin, login), func() time.Time { return start })
	cookie := softSignIn(t, s, key)
	j := windowPreview(t, s)
	windowMerge(t, j) // Needs you renders a checkbox associated with a separate form.
	questions := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"questions":[{"id":"evt_01m0000000e008000000000001","type":"question.asked",
			"to":["act_01m6a6ft00e40r2081040g2081"],"created_at":"2026-12-02T11:00:00Z","metadata":{"questions":[
				{"header":"Format","question":"Which format?","options":[{"label":"Plain"}]},
				{"header":"Extras","question":"Any extras?","multiple":true,"options":[{"label":"Summary"}]}
			]}}]}`))
	}))
	t.Cleanup(questions.Close)
	list, err := approval.ReadOpenQuestions(t.Context(), questions.URL, "act_01m6a6ft00e40r2081040g2081", egresstest.ApprovalApp)
	must(t, err)
	s.SetQuestions(func() ([]approval.OpenQuestion, bool) { return list, true })
	s.SetQuestionAnswers(func(context.Context, approval.FrozenQuestionAnswer, []byte, time.Time) approval.QuestionSendResult {
		t.Error("browser fixture must not send an answer")
		return approval.QuestionRefused
	}, nil)
	p := proposeRun(t, j, "checkout", start)
	startRun(t, j, p, start)
	must(t, j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply"}, start))
	must(t, j.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerWorking}, start))
	s.actions.CanStopRun = func(id string) bool { return id == p.ID }
	s.actions.StopRun = func(id string) error {
		return j.RecordRunner(id, approval.RunnerEvent{Kind: approval.RunnerFinished, Text: "Fixture stopped."}, start)
	}
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set(tailLogin, login)
		s.ServeHTTP(w, r)
	}))
	t.Cleanup(fixture.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	opts := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.Flag("no-proxy-server", true),
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.Flag("host-resolver-rules", "MAP "+s.origin.Host()+" "+fixture.Listener.Addr().String()+", MAP * ~NOTFOUND"))
	if chrome := os.Getenv("BEACON_TEST_CHROME"); chrome != "" {
		opts = append(opts, chromedp.ExecPath(chrome))
	}
	allocCtx, stopBrowser := chromedp.NewExecAllocator(ctx, opts...)
	defer stopBrowser()
	tab, stopTab := chromedp.NewContext(allocCtx)
	defer stopTab()
	// Drive the real deferred script and DOM events, but without waiting for
	// wall-clock intervals or relying on the window manager to occlude a tab.
	must(t, chromedp.Run(tab, chromedp.ActionFunc(func(ctx context.Context) error {
		if err := network.SetCookie(cookie.Name, cookie.Value).WithURL(tailOrigin).WithSecure(true).WithHTTPOnly(true).Do(ctx); err != nil {
			return err
		}
		_, err := page.AddScriptToEvaluateOnNewDocument(`(() => {
			let tick, delay, clock = 0, state = 'visible', ready = false;
			// Chrome still emits lifecycle events while navigating. With the
			// mocked "visible" state, a native visibilitychange could reload
			// the outgoing page. Let only the test drive return events.
			window.addEventListener('visibilitychange', event => {
				if (event.isTrusted) event.stopImmediatePropagation();
			}, true);
			window.addEventListener('pageshow', event => {
				if (!event.isTrusted) return;
				ready = true;
				event.stopImmediatePropagation();
			}, true);
			window.setInterval = (fn, ms) => { tick = fn; delay = ms; return 1; };
			window.clearInterval = () => { tick = null; };
			Object.defineProperty(document, 'visibilityState', {get: () => state});
			Object.defineProperty(performance, 'now', {value: () => clock});
			window.refreshFixture = {
				id: crypto.randomUUID(),
				get ready() { return ready; },
				get delay() { return tick ? delay : 0; },
				tick: () => tick?.(),
				advance: ms => { clock += ms; },
				press: target => target.dispatchEvent(new PointerEvent('pointerdown', {bubbles: true, pointerId: 1, pointerType: 'touch'})),
				visibility: value => { state = value; document.dispatchEvent(new Event('visibilitychange')); },
				show: persisted => window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted})),
				get reloaded() { return performance.getEntriesByType('navigation')[0]?.type === 'reload'; }
			};
		})()`).Do(ctx)
		return err
	}), chromedp.Navigate(tailOrigin+"/")))
	eval := func(js string) {
		t.Helper()
		must(t, chromedp.Run(tab, chromedp.Evaluate(`(() => { const f = refreshFixture; `+js+` })()`, nil)))
	}
	var documentID string
	ready := func(description, condition string) {
		t.Helper()
		id, err := waitForRefreshDocument(tab, documentID, condition)
		if err != nil {
			t.Fatalf("waiting for %s: %v", description, err)
		}
		documentID = id
	}
	loaded := func(path string, delay int, reloaded bool) {
		t.Helper()
		ready(fmt.Sprintf("%s (reload=%t)", path, reloaded),
			`location.href === `+strconv.Quote(tailOrigin+path)+` && f.delay === `+strconv.Itoa(delay)+` && f.reloaded === `+strconv.FormatBool(reloaded))
	}
	loaded("/", 15000, false)
	eval(`const menu = document.querySelector('.home-menu'); menu.open = true;
		f.tick(); if (!f.delay) throw new Error('reloaded with the menu open'); menu.open = false;`)
	eval(`const row = document.querySelector('form[action="/questions/prepare"]').closest('details'); row.open = true;
		f.tick(); if (!f.delay) throw new Error('reloaded with an open row');`)
	must(t, waitFor(tab, `!document.querySelector('#review-paused').hidden`))
	eval(`f.show(false);
		if (!f.delay) throw new Error('reload started on an ordinary pageshow');
		const q = document.querySelector('form[action="/questions/prepare"]');
		// Isolate form guards from the open-row guard tested above.
		q.closest('details').after(q); document.querySelector('details[open]').open = false;
		const field = q.elements['custom-0'];
		const kept = reason => {
			f.tick();
			if (!f.delay) throw new Error('timer reloaded ' + reason);
			f.visibility('hidden'); f.visibility('visible');
			if (!f.delay) throw new Error('return reloaded ' + reason);
			f.show(true);
			if (!f.delay) throw new Error('pageshow reloaded ' + reason);
		};
		field.focus(); kept('a focused empty answer');
		field.value = 'draft'; field.blur(); kept('a blurred custom answer');
		if (field.value !== 'draft') throw new Error('custom answer changed');
		field.value = '';
		const radio = q.querySelector('input[type=radio][value="0"]');
		radio.click(); kept('a single choice');
		q.querySelector('input[type=radio][value=""]').click();
		const check = q.querySelector('input[type=checkbox]');
		check.click(); kept('a multiple-choice selection');
		check.click();
		const model = q.appendChild(document.createElement('select'));
		model.add(new Option('Default')); model.add(new Option('Other'));
		model.selectedIndex = 1; kept('a changed select'); model.selectedIndex = 0;
		const note = q.appendChild(document.createElement('input'));
		note.value = 'draft'; kept('an unfocused text input'); note.value = '';
		const approve = document.querySelector('[data-approve-all] button');
		approve.focus(); kept('a focused Approve all button'); approve.blur();
		const batch = document.querySelector('input[form=home-batch]');
		batch.focus(); kept('a focused untouched batch checkbox'); batch.blur();
		f.tick();
		if (f.delay) throw new Error('restoring form defaults did not release refresh');`)
	loaded("/", 15000, true)
	// Reproduce the post-tap state iOS can leave behind: Select is unchecked,
	// but it remains both focused and hovered after the app becomes visible.
	const selectBox = `input[form=home-batch]`
	must(t, chromedp.Run(tab, chromedp.Click(selectBox, chromedp.ByQuery)))
	eval(`f.advance(600); f.tick();
		if (!f.delay) throw new Error('reload started with a batch selected');`)
	must(t, chromedp.Run(tab, chromedp.Click(selectBox, chromedp.ByQuery)))
	eval(`const check = document.querySelector('input[form=home-batch]');
		if (check.checked || check !== document.activeElement || !check.matches(':hover')) throw new Error('missing iOS post-tap fixture state');
		f.advance(600); f.visibility('hidden');
		if (f.delay) throw new Error('hidden page kept its timer');
		f.visibility('visible');
		if (f.delay) throw new Error('leftover focus on the cleared batch checkbox blocked refresh');`)
	loaded("/", 15000, true)
	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/?fixture=resume")))
	loaded("/?fixture=resume", 15000, false)
	eval(`f.press(document.querySelector('input[form=home-batch]')); f.tick();
		if (!f.delay) throw new Error('reload started during a touch press');
		f.visibility('hidden');
		if (f.delay) throw new Error('hidden page kept its timer');
		f.visibility('visible');
		if (f.delay) throw new Error('stale touch press blocked refresh on return');`)
	loaded("/?fixture=resume", 15000, true)
	// Commit a fresh document before setting the fragment. The case simulates
	// a persisted pageshow, not Chrome's history traversal or anchor scrolling.
	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/?fixture=back")))
	loaded("/?fixture=back", 15000, false)
	eval(`history.replaceState(history.state, '', '#incoming');
		f.press(document.querySelector('input[form=home-batch]')); f.show(true);
		if (f.delay) throw new Error('stale touch press blocked refresh on pageshow');`)
	loaded("/?fixture=back#incoming", 15000, true)
	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/sent")))
	loaded("/sent", 15000, false)
	eval(`f.tick();
		if (f.delay) throw new Error('the Sent to Signal list did not start reloading');`)
	loaded("/sent", 15000, true)

	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/")))
	loaded("/", 15000, false)
	eval(`const q = document.querySelector('form[action="/questions/prepare"]');
		q.closest('details').open = true;
		q.querySelector('input[type=radio][value="0"]').click();
		q.querySelector('input[type=checkbox]').click();
		q.querySelector('button').click();
		f.visibility('hidden'); f.visibility('visible'); f.show(true); f.tick();
		if (!f.delay || !document.documentElement.hasAttribute('data-row-busy')) throw new Error('answer preparation did not stay in the list');`)
	must(t, waitFor(tab, `location.pathname === '/' && document.querySelector('#answer-go')?.hidden === false`))
	eval(`navigator.credentials.get = () => new Promise(() => {});
		document.getElementById('answer-go').click();
		document.getElementById('answer-go').closest('details').open = false;
		f.visibility('hidden'); f.visibility('visible'); f.show(true); f.tick();
		if (!f.delay || f.reloaded || !document.getElementById('answer-go').disabled) throw new Error('passkey ceremony did not stay pending without refresh');`)

	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/p/"+p.ID)))
	loaded("/p/"+p.ID, 5000, false)
	eval(`const stop = document.querySelector('form[action="/stop-run"] button');
		stop.focus(); f.tick();
		if (!f.delay) throw new Error('reload started while Stop had focus');
		const key = type => stop.dispatchEvent(new KeyboardEvent(type, {bubbles: true, key: ' '}));
		key('keydown'); f.tick();
		if (!f.delay) throw new Error('reload started during keyboard activation of Stop');
		key('keyup'); stop.blur(); f.tick();
		if (!f.delay) throw new Error('reload started after release of the Stop key');
		f.advance(600);
		const fire = type => stop.dispatchEvent(new PointerEvent(type, {bubbles: true, pointerId: 1, pointerType: 'touch'}));
		fire('pointerdown'); f.tick();
		if (!f.delay) throw new Error('reload started during a touch press');
		fire('pointerup'); f.tick();
		if (!f.delay) throw new Error('reload started between touch release and click');
		stop.click(); f.tick();
		if (f.delay) throw new Error('reload timer still running after form submit');`)
	ready("stopped run", `document.body.textContent.includes('Fixture stopped.') && f.delay === 0`)
}

func waitForRefreshDocument(ctx context.Context, previous, condition string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	// The previous document can still answer while the navigation commits,
	// even on a second reload at the same URL with the same timer.
	expr := `(() => {
		const f = window.refreshFixture;
		return f?.ready && f.id !== ` + strconv.Quote(previous) + ` && (` + condition + `) ? f.id : '';
	})()`
	for {
		var id string
		if err := chromedp.Run(ctx, chromedp.Evaluate(expr, &id)); err != nil {
			if !lostToNavigation(err) {
				return "", err
			}
		} else if id != "" {
			return id, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
		}
	}
}

type reportLines chan string

func (lines reportLines) Write(b []byte) (int, error) {
	select {
	case lines <- string(b):
	default:
	}
	return len(b), nil
}

// lostToNavigation reports whether a probe failed only because the tab lost
// its execution context while a navigation committed. The caller probes the
// replacement document on the same tab; it never replays an action.
func lostToNavigation(err error) bool {
	var protocolErr *cdproto.Error
	if !errors.As(err, &protocolErr) || protocolErr.Code != -32000 {
		return false
	}
	switch protocolErr.Message {
	case "Inspected target navigated or closed", "Execution context was destroyed.", "Cannot find default execution context":
		return true
	}
	return false
}

// waitFor polls a read-only predicate. A click that submits a form returns
// before the navigation it starts commits, so a probe can land mid-commit.
func waitFor(ctx context.Context, expr string) error {
	deadline := time.Now().Add(20 * time.Second)
	for {
		var ok bool
		if err := chromedp.Run(ctx, chromedp.Evaluate(expr, &ok)); err != nil && !lostToNavigation(err) {
			return err
		}
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			var html string
			_ = chromedp.Run(ctx, chromedp.Evaluate(`document.documentElement.outerHTML`, &html))
			return errors.New("timed out: " + html)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func addVirtualAuthenticator(ctx context.Context) error {
	if err := webauthn.Enable().Do(ctx); err != nil {
		return err
	}
	var res struct {
		AuthenticatorID string `json:"authenticatorId"`
	}
	err := cdp.Execute(ctx, "WebAuthn.addVirtualAuthenticator", map[string]any{
		"options": map[string]any{
			"protocol":                    "ctap2",
			"ctap2Version":                "ctap2_1",
			"transport":                   "internal",
			"hasResidentKey":              true,
			"hasUserVerification":         true,
			"isUserVerified":              true,
			"automaticPresenceSimulation": true,
			"hasPrf":                      true,
			"hasHmacSecret":               true,
			"defaultBackupEligibility":    true,
			"defaultBackupState":          true,
		},
	}, &res)
	if err == nil && res.AuthenticatorID != "" {
		return nil
	}
	_, err = webauthn.AddVirtualAuthenticator(&webauthn.VirtualAuthenticatorOptions{
		Protocol:                    webauthn.AuthenticatorProtocolCtap2,
		Ctap2version:                webauthn.Ctap2versionCtap21,
		Transport:                   webauthn.AuthenticatorTransportInternal,
		HasResidentKey:              true,
		HasUserVerification:         true,
		IsUserVerified:              true,
		AutomaticPresenceSimulation: true,
		HasPrf:                      true,
		DefaultBackupEligibility:    true,
		DefaultBackupState:          true,
	}).Do(ctx)
	return err
}
