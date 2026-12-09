package review

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

func TestBrowserCompactNeedsYou(t *testing.T) {
	wall := time.Now()
	s, cookie, key, prf := registeredPreviewAt(t, makeOrigin(t, tailOrigin, login), func() time.Time { return start.Add(time.Since(wall)) })
	j := windowPreview(t, s)
	s.actions.Approve = func([]approval.Frozen, []byte, []byte, []byte, io.Closer) error {
		return fmt.Errorf("browser layout fixture does not dispatch actions")
	}
	opts := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, 200))
	postAssertion(t, s, cookie, key, prf, "/window/approve", opts.Nonce, opts.Challenge, 200)
	for range 4 {
		windowMerge(t, j)
	}
	proposeRun(t, j, "docs", start)
	proposeRun(t, j, "website", start)
	s.SetQuestions(func() ([]approval.OpenQuestion, bool) {
		return []approval.OpenQuestion{{ID: "evt_01m0000000e008000000000001", OpenedAt: start, Asker: "Documentation agent", ThreadTitle: "Release notes"}}, true
	})
	const draftID = "evt_01m0000000e008000000000002"
	var reads atomic.Int32
	s.SetPlaybook(Playbook{
		Inbox: func() (approval.PlaybookInbox, bool) {
			return approval.PlaybookInbox{Asks: []approval.PlaybookAsk{{ID: draftID, Scope: "org", Title: "Support handoff checklist", Proposer: "Documentation agent"}}}, true
		},
		Preview: func(context.Context, string, []string) ([]approval.PlaybookDraft, error) {
			reads.Add(1)
			return []approval.PlaybookDraft{{ID: draftID, Scope: "org", RawDiff: "fixture draft detail"}}, nil
		},
	})
	// Non-Signal fixture: serves the local review UI to a disposable browser.
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set(tailLogin, login)
		s.ServeHTTP(w, r)
	}))
	t.Cleanup(fixture.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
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
	for _, size := range []struct {
		width, height int64
		visible       int
	}{{1280, 800, 5}, {1280, 700, 5}, {390, 844, 3}} {
		for _, scheme := range []string{"light", "dark"} {
			name := fmt.Sprintf("%dx%d-%s", size.width, size.height, scheme)
			t.Run(name, func(t *testing.T) {
				must(t, chromedp.Run(tab,
					emulation.SetDeviceMetricsOverride(size.width, size.height, 1, size.width < 500),
					emulation.SetTouchEmulationEnabled(size.width < 500),
					emulation.SetEmulatedMedia().WithFeatures([]*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: scheme}}),
					chromedp.Navigate(tailOrigin+"/"), chromedp.WaitVisible("#pending-rows", chromedp.ByQuery)))
				must(t, chromedp.Run(tab, chromedp.Evaluate(fmt.Sprintf(`(() => {
					const bar = document.querySelector('.home-bar').getBoundingClientRect();
					const header = document.querySelector('#needs-you-heading').getBoundingClientRect();
					const width = document.documentElement.clientWidth;
					const checkBar = () => {
						const nav = document.querySelector('.home-bar nav').getBoundingClientRect();
						const refresh = document.querySelector('.home-stamp > a').getBoundingClientRect();
						const menu = document.querySelector('.home-menu summary').getBoundingClientRect();
						if (bar.height > 48 || (%d === 1280 && header.top > 64) || scrollY ||
							refresh.width === 0 || refresh.left < nav.right || refresh.right > menu.left || menu.right > width || document.documentElement.scrollWidth > width)
							throw new Error('Bar/header or initial viewport overflow: ' + JSON.stringify({bar: bar.height, header: header.top, nav: nav.right, refresh: refresh.toJSON(), menu: menu.right, width}));
					};
					checkBar();
					if (%d === 390) {
						// Exercise a wider timestamp regardless of the platform's font metrics.
						const stamp = document.querySelector('#review-updated');
						stamp.style.letterSpacing = '0.35em';
						checkBar();
						if (stamp.clientWidth === 0 || stamp.scrollWidth <= stamp.clientWidth)
							throw new Error('Expected the wider timestamp to truncate without losing Refresh or the menu');
						stamp.style.removeProperty('letter-spacing');
					}
					const windowStrip = document.querySelector('#approve-all');
					if (!windowStrip) throw new Error('Window fixture missing');
					const gap = windowStrip.getBoundingClientRect().top - bar.bottom;
					if (gap !== 8) throw new Error('Expected the 8px first-section gap above approve-all, got ' + gap);
					for (const button of windowStrip.querySelectorAll('button')) {
						if (button.getBoundingClientRect().height < 24) throw new Error('Window button is shorter than 24 px');
					}
					const rows = [...document.querySelectorAll('#pending-rows > li')];
					if (rows.length !== 8) throw new Error('Expected eight pending rows, got ' + rows.length);
					rows.forEach((row, i) => {
						const box = row.getBoundingClientRect();
						if (row.querySelector('details[open]') || (%d === 1280 && box.height > 64) || (i < %d && box.bottom > innerHeight))
							throw new Error('Collapsed row ' + i + ' at ' + JSON.stringify(box));
					});
				})()`, size.width, size.width, size.width, size.visible), nil)))
				if dir := os.Getenv("BEACON_TEST_SCREENSHOTS"); dir != "" && size.height != 700 {
					var png []byte
					must(t, chromedp.Run(tab, chromedp.CaptureScreenshot(&png)))
					must(t, os.WriteFile(filepath.Join(dir, "needs-you-"+name+".png"), png, 0o600))
				}
			})
		}
	}
	if got := reads.Load(); got != 0 {
		t.Fatalf("collapsed list loaded %d draft previews", got)
	}
	const selector = "#row-" + draftID
	must(t, chromedp.Run(tab, chromedp.Click(selector+" summary", chromedp.ByQuery)))
	must(t, waitFor(tab, `!!document.querySelector('[data-draft-fragment]')?.textContent.includes('fixture draft detail') && !document.querySelector('#review-paused').hidden`))
	must(t, chromedp.Run(tab, chromedp.Click(selector+" summary", chromedp.ByQuery)))
	must(t, waitFor(tab, `!document.querySelector('[data-draft-fragment]') && document.querySelector('#review-paused').hidden`))
	if got := reads.Load(); got != 1 {
		t.Fatalf("opened draft caused %d preview reads", got)
	}
	// With no script, the native disclosure still opens and its ordinary link
	// navigates to the same draft rather than trying to fetch an inline preview.
	must(t, chromedp.Run(tab, emulation.SetScriptExecutionDisabled(true), chromedp.Navigate(tailOrigin+"/"), chromedp.Click(selector+" summary", chromedp.ByQuery),
		chromedp.Click(selector+` a[href^="/playbook/org#"]`, chromedp.ByQuery), chromedp.WaitVisible("#"+draftID, chromedp.ByQuery)))
	if got := reads.Load(); got != 2 {
		t.Fatalf("no-script link should read the detail page once; %d reads total", got)
	}
}
