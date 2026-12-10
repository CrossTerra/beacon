package review

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

// An inline review rendered while the dispatcher is held is reset to the row's
// Review again control, which starts a new review once Beacon is free.
func TestBrowserBusyRowOffersReviewAgain(t *testing.T) {
	wall := time.Now()
	s, cookie, _, _ := registeredPreviewAt(t, makeOrigin(t, tailOrigin, login), func() time.Time { return start.Add(time.Since(wall)) })
	var busy atomic.Bool
	busy.Store(true)
	s.actions.DispatcherBusy = busy.Load
	p := addPost(t, s)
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
	row := "#row-" + p.ID
	must(t, chromedp.Run(tab, network.SetCookie(cookie.Name, cookie.Value).WithURL(tailOrigin).WithSecure(true),
		chromedp.Navigate(tailOrigin+"/"), chromedp.Click(row+" summary", chromedp.ByQuery),
		chromedp.Click(row+` form[action="/freeze"] button`, chromedp.ByQuery)))
	must(t, waitFor(tab, `!!(!document.querySelector('`+row+` #ceremony-go') &&
		!document.querySelector('`+row+` [data-dispatcher-busy]') &&
		document.querySelector('`+row+` [role=alert]')?.textContent.includes('Beacon is busy') &&
		document.querySelector('`+row+` [data-row-content] button')?.textContent === 'Review again')`))
	busy.Store(false)
	must(t, chromedp.Run(tab, chromedp.Click(row+` [data-row-content] button`, chromedp.ByQuery)))
	must(t, waitFor(tab, `!!(document.querySelector('`+row+` details')?.open && !!document.querySelector('`+row+` form[action="/freeze"]'))`))
	must(t, chromedp.Run(tab, chromedp.Click(row+` form[action="/freeze"] button`, chromedp.ByQuery)))
	must(t, waitFor(tab, `!!(document.querySelector('`+row+` #ceremony-go')?.disabled === false &&
		!document.querySelector('`+row+` [data-dispatcher-busy]'))`))
}
