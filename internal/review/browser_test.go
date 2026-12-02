package review

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	"golang.org/x/sys/unix"
)

// TestBrowserRegistersThroughThePageCSP drives Chrome's virtual authenticator
// through /passkeys/new. The ceremony posts with fetch, so this fails if
// connect-src does not allow 'self'.
func TestBrowserRegistersThroughThePageCSP(t *testing.T) {
	lockReviewPort(t)
	lns := listenReview(t)
	dir := filepath.Join(privateTempDir(t), "state")
	code, err := passkey.Issue(dir, time.Now())
	must(t, err)
	j, err := approval.OpenJournal(dir, time.Now(), "")
	must(t, err)
	t.Cleanup(func() { j.Close() })
	s := New(makeOrigin(t, approval.LocalOrigin, ""), j, time.Now)
	s.SetState(dir)
	reports := make(reportLines, 4)
	s.SetDiagnostics(reports)
	srv := &httpServer{s}
	for _, ln := range lns {
		go srv.Serve(ln)
	}
	t.Cleanup(func() {
		for _, ln := range lns {
			ln.Close()
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", "new"),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-dev-shm-usage", true),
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
	must(t, chromedp.Run(taskCtx, chromedp.Navigate("http://localhost:7317/sign-in")))
	must(t, waitFor(taskCtx, `document.body.textContent.includes("No passkey is enrolled") && !document.getElementById("sign-in-go")`))
	if err := chromedp.Run(taskCtx, chromedp.Navigate("http://localhost:7317/passkeys/new")); err != nil {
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
}

// Use an ephemeral TLS listener with Chrome's host mapping. Never use the
// installed service's port or contact a real tailnet host.
func TestBrowserPasskeySignInThroughPageCSP(t *testing.T) {
	const landingHost = "landing.example.test"
	s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, tailOrigin, login), time.Now)
	must(t, os.Remove(filepath.Join(s.state, "write-vault.json")))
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
}

func TestBrowserReviewRefresh(t *testing.T) {
	s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, tailOrigin, login), func() time.Time { return start })
	cookie := softSignIn(t, s, key)
	j := windowPreview(t, s)
	windowMerge(t, j) // Needs you renders a checkbox associated with a separate form.
	questions := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"questions":[{"id":"evt_01m0000000e008000000000001","type":"question.asked",
			"to":["act_01m6a6ft00e40r2081040g2081"],"created_at":"2026-12-02T11:00:00Z","metadata":{"questions":[
				{"header":"Format","question":"Which format?","options":[{"label":"Plain"}]},
				{"header":"Extras","question":"Any extras?","multiple":true,"options":[{"label":"Summary"}]}
			]}}]}`))
	}))
	t.Cleanup(questions.Close)
	list, err := approval.ReadOpenQuestions(t.Context(), questions.URL, "act_01m6a6ft00e40r2081040g2081", func(http.Header) {})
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
		_, err := page.AddScriptToEvaluateOnNewDocument(`
			let tick, delay, clock = 0, state = 'visible';
			window.setInterval = (fn, ms) => { tick = fn; delay = ms; return 1; };
			window.clearInterval = () => { tick = null; };
			Object.defineProperty(document, 'visibilityState', {get: () => state});
			Object.defineProperty(performance, 'now', {value: () => clock});
			window.refreshFixture = {
				get delay() { return tick ? delay : 0; },
				tick: () => tick?.(),
				advance: ms => { clock += ms; },
				press: target => target.dispatchEvent(new PointerEvent('pointerdown', {bubbles: true, pointerId: 1, pointerType: 'touch'})),
				visibility: value => { state = value; document.dispatchEvent(new Event('visibilitychange')); },
				show: persisted => window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted})),
				get reloaded() { return performance.getEntriesByType('navigation')[0].type === 'reload'; }
			};`).Do(ctx)
		return err
	}), chromedp.Navigate(tailOrigin+"/")))
	eval := func(js string) {
		t.Helper()
		must(t, chromedp.Run(tab, chromedp.Evaluate(`(() => { const f = refreshFixture; `+js+` })()`, nil)))
	}
	must(t, waitFor(tab, `refreshFixture.delay === 15000`))
	eval(`f.show(false);
		if (!f.delay) throw new Error('reload started on an ordinary pageshow');
		const q = document.querySelector('form[action="/questions/prepare"]');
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
		f.tick();`)
	must(t, waitFor(tab, `refreshFixture.reloaded && refreshFixture.delay === 15000`))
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
		f.visibility('visible');`)
	must(t, waitFor(tab, `refreshFixture.reloaded && refreshFixture.delay === 15000`))
	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/?fixture=resume")))
	must(t, waitFor(tab, `refreshFixture.delay === 15000`))
	eval(`f.press(document.querySelector('input[form=home-batch]')); f.tick();
		if (!f.delay) throw new Error('reload started during a touch press');
		f.visibility('hidden');
		if (f.delay) throw new Error('hidden page kept its timer');
		f.visibility('visible');`)
	must(t, waitFor(tab, `refreshFixture.reloaded && location.search === '?fixture=resume'`))
	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/?fixture=back#incoming")))
	must(t, waitFor(tab, `refreshFixture.delay === 15000`))
	eval(`f.press(document.querySelector('input[form=home-batch]')); f.show(true);`)
	must(t, waitFor(tab, `refreshFixture.reloaded && location.search === '?fixture=back' && location.hash === '#incoming'`))
	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/sent")))
	must(t, waitFor(tab, `refreshFixture.delay === 15000`))
	eval(`f.tick();`)
	must(t, waitFor(tab, `refreshFixture.reloaded && location.pathname === '/sent'`))

	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/")))
	must(t, waitFor(tab, `refreshFixture.delay === 15000`))
	eval(`const q = document.querySelector('form[action="/questions/prepare"]');
		q.querySelector('input[type=radio][value="0"]').click();
		q.querySelector('input[type=checkbox]').click();
		q.querySelector('button').click();
		f.visibility('hidden'); f.visibility('visible'); f.show(true); f.tick();
		if (f.delay) throw new Error('answer preparation restarted the timer');`)
	must(t, waitFor(tab, `location.pathname === '/questions/prepare' && document.querySelector('#answer-go')?.hidden === false`))
	eval(`navigator.credentials.get = () => new Promise(() => {});
		document.getElementById('answer-go').click();
		f.visibility('hidden'); f.visibility('visible'); f.show(true); f.tick();
		if (f.delay || f.reloaded || !document.getElementById('answer-go').disabled) throw new Error('passkey ceremony did not stay pending without refresh');`)

	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/p/"+p.ID)))
	must(t, waitFor(tab, `refreshFixture.delay === 5000`))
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
	must(t, waitFor(tab, `document.body.textContent.includes('Fixture stopped.') && refreshFixture.delay === 0`))
}

type reportLines chan string

func (lines reportLines) Write(b []byte) (int, error) {
	select {
	case lines <- string(b):
	default:
	}
	return len(b), nil
}

type httpServer struct{ h *Site }

func (s httpServer) Serve(ln net.Listener) { http.Serve(ln, s.h) }

func listenReview(t *testing.T) []net.Listener {
	t.Helper()
	var opened []net.Listener
	closeAll := func() {
		for _, ln := range opened {
			ln.Close()
		}
	}
	for _, addr := range []string{"127.0.0.1:7317", "[::1]:7317"} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			closeAll()
			t.Fatal(err)
		}
		opened = append(opened, ln)
	}
	return opened
}

func lockReviewPort(t *testing.T) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(os.TempDir(), "beacon-test-7317.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		f.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		unix.Flock(int(f.Fd()), unix.LOCK_UN)
		f.Close()
	})
}

func waitFor(ctx context.Context, expr string) error {
	deadline := time.Now().Add(20 * time.Second)
	for {
		var ok bool
		if err := chromedp.Run(ctx, chromedp.Evaluate(expr, &ok)); err != nil {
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
