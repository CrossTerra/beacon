package review

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/service"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

func TestBrowserCompactNeedsYou(t *testing.T) {
	wall := time.Now()
	s, cookie, key, prf := registeredPreviewAt(t, makeOrigin(t, tailOrigin, login), func() time.Time { return start.Add(time.Since(wall)) })
	j := windowPreview(t, s, approval.Merge)
	s.actions.Approve = func([]approval.Frozen, []byte, []byte, []byte, []io.Closer) error {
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
	var refreshGets atomic.Int32
	// Non-Signal fixture: serves the local review UI to a disposable browser.
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "fixture=manual" {
			refreshGets.Add(1)
		}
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
	// With approve-all showing, keep five full rows visible at 1280×800 and
	// 1280×700, and three at 390×844.
	for _, size := range []struct {
		width, height int64
		visible       int
		touch         bool
	}{{1280, 800, 5, false}, {1280, 700, 5, false}, {1280, 800, 5, true}, {390, 844, 3, true}} {
		for _, scheme := range []string{"light", "dark"} {
			phone := size.width == 390
			name := fmt.Sprintf("%dx%d-%s", size.width, size.height, scheme)
			if size.touch && !phone {
				name += "-touch"
			}
			t.Run(name, func(t *testing.T) {
				must(t, chromedp.Run(tab,
					emulation.SetDeviceMetricsOverride(size.width, size.height, 1, phone),
					emulation.SetTouchEmulationEnabled(size.touch),
					emulation.SetEmulatedMedia().WithFeatures([]*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: scheme}}),
					chromedp.Navigate(tailOrigin+"/"), chromedp.WaitVisible("#pending-rows", chromedp.ByQuery)))
				must(t, chromedp.Run(tab, chromedp.Evaluate(appearanceLayout, nil), chromedp.Evaluate(homeBarLayout(false), nil)))
				must(t, chromedp.Run(tab, chromedp.Evaluate(fmt.Sprintf(`(() => {
					const phone = %t;
					const touch = %t;
					const bar = document.querySelector('.home-bar').getBoundingClientRect();
					const header = document.querySelector('#needs-you-heading').getBoundingClientRect();
					if (matchMedia('(pointer: coarse)').matches !== touch)
						throw new Error('Wrong pointer emulation');
					if (bar.height > 48 || scrollY) throw new Error('Unexpected top bar height or scroll');
					const windowStrip = document.querySelector('#approve-all');
					if (!windowStrip) throw new Error('Window fixture missing');
					const box = el => el.getBoundingClientRect();
					const near = (a, b) => Math.abs(a - b) <= 1;
					const strip = box(windowStrip);
					const gap = strip.top - bar.bottom;
					if (gap < 8 || !near(gap, phone ? 8 : 12)) throw new Error('Wrong gap above approve-all: ' + gap);
					if (header.top - strip.bottom < 8) throw new Error('Missing gap below approve-all');
					const pending = document.querySelector('#pending-rows');
					if (!near(strip.left, header.left) || !near(strip.right, box(pending).right))
						throw new Error('Approve-all is not aligned to the content column');
					const style = getComputedStyle(windowStrip);
					const panelStyle = getComputedStyle(pending);
					for (const corner of ['borderTopLeftRadius', 'borderTopRightRadius', 'borderBottomLeftRadius', 'borderBottomRightRadius']) {
						if (!(parseFloat(style[corner]) > 0) || style[corner] !== panelStyle[corner])
							throw new Error('Wrong approve-all ' + corner + ': ' + style[corner]);
					}
					const text = windowStrip.querySelector(':scope > span');
					const buttons = [...windowStrip.querySelectorAll('button')];
					if (buttons.length !== 2) throw new Error('Expected Renew and End');
					const [renew, end] = buttons.map(box);
					const clearance = rect => Math.min(rect.top - strip.top, strip.bottom - rect.bottom, rect.left - strip.left, strip.right - rect.right);
					for (const button of [renew, end]) {
						if (button.height < 24) throw new Error('Window button is shorter than 24 px');
						if (clearance(button) < 6)
							throw new Error('Approve-all button has less than 6px of clearance: ' + JSON.stringify(button));
					}
					const mid = rect => rect.top + rect.height / 2;
					if (!near(renew.height, end.height) || !near(mid(renew), mid(end)) || !near(end.left - renew.right, 8) ||
						!near(strip.right - end.right, parseFloat(style.paddingRight)))
						throw new Error('Approve-all buttons are not evenly spaced and right-aligned');
					const status = box(text);
					const aligned = phone ? status.bottom <= renew.top || status.right <= renew.left :
						near(mid(status), mid(renew)) && near(status.height, parseFloat(getComputedStyle(text).lineHeight));
					if (!aligned || clearance(status) < 6 || text.scrollWidth > text.clientWidth)
						throw new Error('Approve-all status is not aligned or does not fit within the padding');
					const rows = [...pending.children];
					if (rows.length !== 8) throw new Error('Expected eight pending rows, got ' + rows.length);
					rows.forEach((row, i) => {
						const rect = box(row);
						if (row.querySelector('details[open]') || (!phone && rect.height > 64) || (i < %d && rect.bottom > innerHeight))
							throw new Error('Collapsed row ' + i + ' at ' + JSON.stringify(rect));
					});
				})()`, phone, size.touch, size.visible), nil)))
				if dir := os.Getenv("BEACON_TEST_SCREENSHOTS"); dir != "" && size.height != 700 && (!size.touch || phone) {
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

	// On a narrow screen, same-page navigation should dismiss the menu and
	// release its refresh pause, even if the chosen section is already selected.
	must(t, chromedp.Run(tab, emulation.SetDeviceMetricsOverride(320, 844, 1, true), chromedp.Navigate(tailOrigin+"/#incoming")))
	for _, anchor := range []string{"#incoming", "#needs-you", "#incoming"} {
		must(t, chromedp.Run(tab, chromedp.Click(".home-menu summary", chromedp.ByQuery)))
		must(t, waitFor(tab, `document.querySelector('.home-menu').open && !document.querySelector('#review-paused').hidden`))
		must(t, chromedp.Run(tab, chromedp.Click(fmt.Sprintf(`.home-menu-nav a[href="/%s"]`, anchor), chromedp.ByQuery)))
		must(t, waitFor(tab, fmt.Sprintf(`location.hash === %q && !document.querySelector('.home-menu').open && document.querySelector('#review-paused').hidden`, anchor)))
	}

	// With scripts disabled, Refresh fetches a fresh document with the same
	// query and, as before, does not keep the section anchor.
	const refreshPage = tailOrigin + "/?fixture=manual#incoming"
	must(t, chromedp.Run(tab, emulation.SetScriptExecutionDisabled(true), chromedp.Navigate(refreshPage),
		chromedp.Click(".home-menu summary", chromedp.ByQuery), chromedp.Click(`.home-menu a[href=""]`, chromedp.ByQuery),
		chromedp.WaitNotPresent(".home-menu[open]", chromedp.ByQuery)))
	if got := refreshGets.Load(); got != 2 {
		t.Fatalf("initial navigation and Refresh should GET the same page; got %d requests", got)
	}
	var fragment string
	must(t, chromedp.Run(tab, chromedp.Evaluate("location.hash", &fragment)))
	if fragment != "" {
		t.Fatalf("manual Refresh kept section anchor %q", fragment)
	}
	// With no script, the native disclosure still opens and its ordinary link
	// navigates to the same draft rather than trying to fetch an inline preview.
	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/"), chromedp.Click(selector+" summary", chromedp.ByQuery),
		chromedp.Click(selector+` a[href^="/playbook/org#"]`, chromedp.ByQuery), chromedp.WaitVisible("#"+draftID, chromedp.ByQuery)))
	if got := reads.Load(); got != 2 {
		t.Fatalf("no-script link should read the detail page once; %d reads total", got)
	}
	// A pending retry is visible without expanding the row. A final refusal
	// removes the badge and shows the last code when the row is expanded.
	must(t, chromedp.Run(tab, emulation.SetScriptExecutionDisabled(false)))
	at := s.now()
	w, err := j.Window(at)
	must(t, err)
	p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "Fixture.", Params: approval.Object{
		"repo": "acme/fixture", "number": int64(25), "base": "main", "head": strings.Repeat("a", 40), "method": "squash"}},
		approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 20, PIDVersion: 2, UniqueID: 3,
			AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{5, 6}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}, at)
	must(t, err)
	_, ws, err := j.WindowRequest(p.ID, at)
	must(t, err)
	must(t, j.RecordWindowPreflight(p.ID, ws, "mergeability_unknown", true, at))
	row := "#row-" + p.ID
	badge := row + " summary .feed-badge"
	var text string
	must(t, chromedp.Run(tab, chromedp.Navigate(tailOrigin+"/"), chromedp.Text(badge, &text, chromedp.ByQuery)))
	if text != "Re-checking (mergeability)" {
		t.Fatalf("missing retry badge: %q", text)
	}
	_, ws, err = j.WindowRequest(p.ID, s.now())
	must(t, err)
	must(t, j.RecordWindowPreflight(p.ID, ws, "not_mergeable", false, s.now()))
	must(t, chromedp.Run(tab, chromedp.Reload(), chromedp.Text(badge, &text, chromedp.ByQuery)))
	if strings.Contains(text, "Re-checking") {
		t.Fatalf("retry badge persisted after a final refusal: %q", text)
	}
	must(t, chromedp.Run(tab, chromedp.Click(row+" summary", chromedp.ByQuery), chromedp.Text(row+" [data-row-content]", &text, chromedp.ByQuery)))
	if !strings.Contains(text, "Last preflight: not_mergeable") {
		t.Fatalf("final preflight code missing: %q", text)
	}

	// A capped held breakdown keeps its marker in view in the collapsed row, at desktop and phone widths, and
	// lists the unlisted remainder when expanded.
	collector := filepath.Join(t.TempDir(), "collector")
	s.SetSentSource(SentSource{Dir: collector})
	must(t, service.WritePass(collector, service.Pass{At: start, Outcome: "ok", Held: cappedHeld()}))
	for _, width := range []int64{1280, 390} {
		must(t, chromedp.Run(tab, emulation.SetDeviceMetricsOverride(width, 844, 1, width == 390), chromedp.Navigate(tailOrigin+"/"),
			chromedp.WaitVisible("#row-held-items", chromedp.ByQuery)))
		must(t, chromedp.Run(tab, chromedp.Evaluate(`(() => {
			const meta = document.querySelector('#row-held-items summary .compact-meta');
			if (!meta || !meta.textContent.trim().startsWith('breakdown incomplete'))
				throw new Error('Missing incomplete marker: ' + (meta && meta.textContent));
			const node = meta.querySelector('bdi').firstChild;
			const range = document.createRange();
			range.setStart(node, 0);
			range.setEnd(node, 'breakdown incomplete'.length);
			const marker = range.getBoundingClientRect(), box = meta.getBoundingClientRect();
			if (marker.width === 0 || marker.right > box.right + 0.5 || marker.left < box.left - 0.5)
				throw new Error('Incomplete marker is clipped: ' + JSON.stringify(marker) + ' in ' + JSON.stringify(box));
		})()`, nil)))
	}
	must(t, chromedp.Run(tab, chromedp.Click("#row-held-items summary", chromedp.ByQuery),
		chromedp.Text("#row-held-items [data-row-content]", &text, chromedp.ByQuery)))
	if !strings.Contains(text, "Breakdown incomplete: 5 held items are not listed by source and reason.") {
		t.Fatalf("expanded held row lost the incomplete marker: %q", text)
	}
}
