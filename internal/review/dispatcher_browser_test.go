package review

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

// The page asks for the passkey only once the dispatcher is free, and keeps the
// review after a busy refusal so the same assertion can still be used.
func TestBrowserWaitsForDispatcherBeforePasskey(t *testing.T) {
	wall := time.Now()
	s, cookie, key, prf := registeredPreviewAt(t, makeOrigin(t, tailOrigin, login), func() time.Time { return start.Add(time.Since(wall)) })
	j := s.journal.(*approval.Journal)
	var d fixtureDispatcher
	d.install(s)
	s.actions.Approve = func(c Claim, items []approval.Frozen, cred, batch, _ []byte, _ io.Closer) error {
		defer c.Release()
		return j.ApproveAll(items, cred, batch, s.now())
	}
	p := addPost(t, s)
	var polls atomic.Int32
	// Non-Signal fixture: serves the local review UI to a disposable browser.
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dispatcher" {
			polls.Add(1)
		}
		r.Header.Set(tailLogin, login)
		s.ServeHTTP(w, r)
	}))
	t.Cleanup(fixture.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	flags := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.Flag("no-proxy-server", true),
		chromedp.Flag("ignore-certificate-errors", true), chromedp.WSURLReadTimeout(45*time.Second),
		chromedp.Flag("host-resolver-rules", "MAP "+s.origin.Host()+" "+fixture.Listener.Addr().String()+", MAP * ~NOTFOUND"))
	if chrome := os.Getenv("BEACON_TEST_CHROME"); chrome != "" {
		flags = append(flags, chromedp.ExecPath(chrome))
	}
	alloc, closeBrowser := chromedp.NewExecAllocator(ctx, flags...)
	defer closeBrowser()
	tab, closeTab := chromedp.NewContext(alloc, chromedp.WithLogf(func(string, ...any) {}), chromedp.WithErrorf(func(string, ...any) {}))
	defer closeTab()
	must(t, chromedp.Run(tab, network.SetCookie(cookie.Name, cookie.Value).WithURL(tailOrigin).WithSecure(true)))

	release := d.attempt(t)
	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/p/"+p.ID), chromedp.Click(`form[action="/freeze"] button`, chromedp.ByQuery)))
	must(t, waitFor(tab, `document.getElementById('ceremony-go')?.disabled === true &&
		document.querySelector('[data-dispatcher-busy]').hidden === false &&
		document.querySelector('[data-dispatcher-busy]').textContent.includes('will ask for your passkey when it is free')`))

	// Stand in for the authenticator with the enrolled fixture key, so the
	// browser posts one real assertion for this exact challenge.
	authenticator := func() {
		t.Helper()
		var raw string
		must(t, chromedp.Run(tab, chromedp.Evaluate(`document.getElementById('ceremony').textContent`, &raw)))
		var opts ceremonyOpts
		must(t, json.Unmarshal([]byte(raw), &opts))
		challenge, err := base64.RawURLEncoding.DecodeString(opts.Challenge)
		must(t, err)
		asserted, err := key.Assert(rpID(s.origin.Host()), s.origin.URL(), challenge, true)
		must(t, err)
		bytes := func(b []byte) string {
			return `Uint8Array.from(atob(` + strconv.Quote(base64.StdEncoding.EncodeToString(b)) + `), c => c.charCodeAt(0)).buffer`
		}
		must(t, chromedp.Run(tab, chromedp.Evaluate(`window.asks = 0;
			navigator.credentials.get = async () => {
				window.asks++;
				return {rawId: `+bytes(asserted.CredentialID)+`, response: {clientDataJSON: `+bytes(asserted.ClientDataJSON)+`,
					authenticatorData: `+bytes(asserted.AuthenticatorData)+`, signature: `+bytes(asserted.Signature)+`},
					getClientExtensionResults: () => ({prf: {results: {first: `+bytes(prf)+`}}})};
			}; true`, nil)))
	}
	click := func() {
		t.Helper()
		must(t, chromedp.Run(tab, chromedp.ActionFunc(func(ctx context.Context) error {
			_, _, err := runtime.Evaluate(`document.getElementById("ceremony-go").click()`).WithUserGesture(true).Do(ctx)
			return err
		})))
	}
	pending := func(p approval.Proposal) {
		t.Helper()
		v, _, err := j.Get(p.ID, s.now())
		must(t, err)
		if v.Status != "pending" {
			t.Fatalf("proposal is %s while the dispatcher was busy", v.Status)
		}
	}
	authenticator()
	click()
	var asks int
	must(t, chromedp.Run(tab, chromedp.Evaluate(`window.asks`, &asks)))
	if asks != 0 {
		t.Fatal("the page asked for a passkey while the dispatcher was busy")
	}
	release()
	must(t, waitFor(tab, `document.getElementById('ceremony-go').disabled === false && document.querySelector('[data-dispatcher-busy]').hidden`))
	if polls.Load() == 0 {
		t.Fatal("the page did not poll the dispatcher state")
	}

	// The dispatcher becomes busy again between the last poll and the click.
	release = d.attempt(t)
	click()
	must(t, waitFor(tab, `window.asks === 1 && document.getElementById('ceremony-go').disabled &&
		document.querySelector('[data-dispatcher-busy]').textContent.includes('your passkey was not used and nothing was recorded')`))
	pending(p)
	release()
	must(t, waitFor(tab, `document.getElementById('ceremony-go').disabled === false &&
		document.querySelector('[data-dispatcher-busy]').textContent.includes('Beacon is free')`))
	click()
	must(t, waitFor(tab, `document.querySelector('h1')?.textContent === 'Approval recorded'`))
	approved := func(p approval.Proposal) {
		t.Helper()
		v, _, err := j.Get(p.ID, s.now())
		must(t, err)
		if v.Status != "approved" {
			t.Fatalf("the same assertion did not approve once free: %s", v.Status)
		}
	}
	approved(p)

	// In Needs you, a busy refusal keeps the inline review open as well.
	q := addPost(t, s)
	row := "#row-" + q.ID
	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/"), chromedp.Click(row+" summary", chromedp.ByQuery),
		chromedp.Click(row+` form[action="/freeze"] button`, chromedp.ByQuery)))
	must(t, waitFor(tab, `!!document.querySelector('`+row+` [data-row-fragment] #ceremony-go') &&
		document.querySelector('`+row+` [data-dispatcher-busy]').hidden`))
	authenticator()
	release = d.attempt(t)
	click()
	must(t, waitFor(tab, `window.asks === 1 && document.querySelector('`+row+` #ceremony-go')?.disabled &&
		document.querySelector('`+row+` [data-dispatcher-busy]').textContent.includes('your passkey was not used')`))
	pending(q)
	release()
	must(t, waitFor(tab, `document.querySelector('`+row+` #ceremony-go').disabled === false`))
	click()
	must(t, waitFor(tab, `!!document.querySelector('`+row+` [role=status]')?.textContent.includes('Approval recorded')`))
	approved(q)

	// A "free" reply that arrives after the hold has ended must not offer the passkey.
	late := addPost(t, s)
	release = d.attempt(t)
	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/p/"+late.ID), chromedp.Click(`form[action="/freeze"] button`, chromedp.ByQuery)))
	must(t, waitFor(tab, `document.getElementById('ceremony-go')?.disabled === true &&
		document.querySelector('[data-dispatcher-busy]').hidden === false`))
	must(t, chromedp.Run(tab, chromedp.Evaluate(`{
		const fetchNow = window.fetch, date = Date.now, perf = performance.now.bind(performance);
		let skew = 0;
		Date.now = () => date() + skew;
		performance.now = () => perf() + skew;
		window.fetch = async (...args) => {
			const reply = await fetchNow(...args);
			if (String(args[0]).includes('/dispatcher')) skew = 200000;
			return reply;
		};
	}`, nil)))
	release()
	must(t, waitFor(tab, `document.querySelector('[data-dispatcher-busy]').textContent.includes('this review has expired')`))
	var enabled bool
	must(t, chromedp.Run(tab, chromedp.Evaluate(`!document.getElementById('ceremony-go').disabled`, &enabled)))
	if enabled {
		t.Fatal("the page offered the passkey after the hold ended")
	}
	pending(late)
}
