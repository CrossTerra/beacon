package review

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

func TestReviewCSSBudget(t *testing.T) {
	css, err := assets.ReadFile("static/beacon.css")
	must(t, err)
	var compressed bytes.Buffer
	w, err := gzip.NewWriterLevel(&compressed, gzip.BestCompression)
	must(t, err)
	_, err = w.Write(css)
	must(t, err)
	must(t, w.Close())
	if compressed.Len() > 12*1024 {
		t.Errorf("beacon.css is %d bytes gzipped; limit is 12 KiB", compressed.Len())
	}
	// The stylesheet is self-contained: no imported sheets, fonts, or subresources.
	if match := regexp.MustCompile(`(?i)@(?:import|font-face)\b|\burl\s*\(`).Find(css); match != nil {
		t.Errorf("beacon.css contains %q", match)
	}
}

type appearancePage struct {
	name, template string
	model          any
}

func appearancePages() []appearancePage {
	const draftID = "evt_01m0000000e008000000000002"
	const proposalID = "apr_01m0000000e008000000000001"
	const title = "Support handoff checklist"
	hash := strings.Repeat("a", 64)
	draft := approval.PlaybookDraft{ID: draftID, Scope: "org", Proposer: "Documentation agent", Hash: hash}
	draft.Diff.After = &approval.PlaybookItem{Name: "support-handoff", Title: title, Text: "Include the open requests and their next owner."}
	draft.Change.Why = "Keep handoffs consistent."
	drafts := []approval.PlaybookDraft{draft}
	merge := approval.Proposal{ID: proposalID, Status: "pending", Version: 1, ProposedAt: start, ExpiresAt: start.Add(time.Hour),
		Request: approval.Request{Type: approval.Merge, Agent: "Release agent", Reason: "Ready for release.",
			Params: approval.Object{"repo": "example/website", "number": int64(42), "base": "main", "head": hash[:40]}}}
	card := approvalCard{Type: approval.Merge, Frozen: approval.Frozen{ID: proposalID, Binding: approval.Binding{Origin: "https://api.github.com", Account: "maintainer"}},
		DestinationLabel: "example/website#42", Fields: []field{{"Head", hash[:40]}, {"Base", "main"}}}
	review := ceremonyPage{Title: "Approve action", Action: "/approve", Button: "Approve with passkey", Cards: []approvalCard{card}}
	window := review
	window.Title, window.Button, window.WindowText = "Approve all", "Open window with passkey", "This window can start eligible requests for the next hour."
	restore := &approval.PlaybookRestoreReview{Scope: "org", Current: 4, Target: 3, Base: draftID}
	fyi := approval.ReleaseFYI{ID: draftID, Scope: "org", Release: 4, ReleasedAt: start}
	sent := sentRow{ID: 1, Title: "Updated a pull request", State: "Sent", Badge: "done", Source: "GitHub", Rule: "Pull requests", AskLabel: "Attention", Ask: "No",
		TimeLabel: "Recorded", When: feedTimeText{UTC: start.Format(time.RFC3339), Local: "Today, 09:15"}}
	mine := approval.PlaybookOwnDraft{ID: draftID, Scope: "org", Title: title, Author: "Documentation agent", Hash: hash}

	return []appearancePage{
		{"approval", "ceremony", review},
		{"approval-recorded", "submitted", []approvalCard{card}},
		{"credentials", "ceremony", ceremonyPage{Title: "Save credentials", Button: "Save with passkey", Action: "/settings/save", Target: &CredentialTarget{Service: "github", Account: "maintainer", Origin: "https://api.github.com"}}},
		{"detail", "proposal", detail{View: approval.View{Proposal: merge}, Review: true, Fields: card.Fields, Exact: hash}},
		{"google", "google-settings", struct {
			GoogleSettings
			Pending, Busy, DeviceReady bool
			CSRF, DeviceHelp           string
		}{GoogleSettings: GoogleSettings{Account: "person@example.test", CalendarScope: "calendar.events.owned"}, DeviceReady: true, DeviceHelp: "Connect on the Mac running Beacon."}},
		{"google-device", "google-device", nil},
		{"google-result", "google-result", "Google action grants saved."},
		{"needs-you-empty", "home", map[string]any{"Rows": []pendingRow{}, "Updated": feedTimeText{}, "Personal": personalCards{}, "PlaybookInbox": approval.PlaybookInbox{}, "Live": true}},
		{"owners", "playbook-change-review", playbookChangePage{Scope: "org", Owners: &approval.PlaybookOwnerReview{}}},
		{"playbook", "playbook-review", playbookPage{Scope: "org", Drafts: drafts, CanConfirm: true, CanDecline: true, CanRestore: true, Dispositions: true}},
		{"playbook-change-confirm", "playbook-change-confirm", playbookChangePage{Scope: "org", Restore: restore}},
		{"playbook-decline", "playbook-decline-confirm", playbookDecisionPage{Scope: "org", Drafts: drafts, Reason: "The checklist already covers this.", Button: "Decline with passkey"}},
		{"playbook-mine", "playbook-mine", struct {
			Drafts      []approval.PlaybookOwnDraft
			CSRF        string
			CanWithdraw bool
		}{Drafts: []approval.PlaybookOwnDraft{mine}, CanWithdraw: true}},
		{"playbook-publish", "playbook-confirm", playbookPage{Scope: "org", Drafts: drafts, Button: "Publish with passkey"}},
		{"playbook-result", "playbook-result", "Draft published."},
		{"playbook-restore", "playbook-change-review", playbookChangePage{Scope: "org", Restore: restore, CanConfirm: true}},
		{"playbook-withdraw", "playbook-withdraw-confirm", playbookDecisionPage{Scope: "org", Drafts: drafts, Button: "Withdraw with passkey"}},
		{"question", "question-confirm", questionConfirmation{Question: approval.OpenQuestion{URL: "https://example.test/"},
			Preview: []approval.QuestionAnswerPreview{{Header: "Handoff", QuestionSelection: approval.QuestionSelection{Custom: "Send the summary tomorrow."}}}}},
		{"question-result", "question-result", "Answer sent."},
		{"refused", "refused", map[string]string{"Operation": "Resolve approval", "Code": "unavailable"}},
		{"register", "register", nil},
		{"registered", "registered", true},
		{"release-fyi-detail", "release-fyi-detail", releaseFYIDetailPage{ID: draftID, CanOpen: true}},
		{"release-fyis", "release-fyis", releaseFYIPage{Rows: []approval.ReleaseFYI{fyi}}},
		{"restriction", "personal-confirm", map[string]any{"Origin": "https://example.test", "Handle": "person", "Stem": "gmail:person:", "Remove": false}},
		{"sent", "sent", sentPage{Rows: []sentRow{sent}, Before: 1, End: 25}},
		{"sent-detail", "sent", sentPage{Item: &sent, Request: `{"title":"Updated a pull request"}`}},
		{"settings", "settings", struct {
			Targets       []CredentialTarget
			Checkouts     []Checkout
			Browsers      []signedInBrowser
			Saved, Google bool
			CSRF          string
		}{Targets: []CredentialTarget{{Service: "github", Origin: "https://api.github.com", Account: "maintainer"}},
			Checkouts: []Checkout{{Name: "website", Path: "/example/website"}}, Google: true,
			Browsers: []signedInBrowser{{Browser: "Chrome on Mac", Method: "Passkey", Current: true, Created: start, Used: start},
				{Browser: "Safari on iPhone", Method: "Passkey", Created: start, Used: start}}}},
		{"sign-in", "sign-in", signInPage{ContinuePath: "/sign-in"}},
		{"window", "approve-all", window},
	}
}

// The fixture renders the actual templates and serves the embedded assets with
// Beacon's CSP. It never opens a vault or submits a form; handler and passkey
// behavior are covered by the existing browser tests.
func TestBrowserReviewAppearance(t *testing.T) {
	fixturePages := appearancePages()
	routes := http.NewServeMux()
	for _, p := range fixturePages {
		routes.HandleFunc("/"+p.name, func(w http.ResponseWriter, r *http.Request) {
			render(w, p.template, http.StatusOK, p.model)
		})
	}
	routes.Handle("/static/", http.FileServerFS(assets))
	// Non-Signal fixture: serves only local review templates and assets to Chrome.
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		new(Site).headers(w.Header())
		routes.ServeHTTP(w, r)
	}))
	t.Cleanup(fixture.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	const origin = "https://appearance.example.test"
	flags := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.Flag("no-proxy-server", true),
		chromedp.Flag("ignore-certificate-errors", true), chromedp.WSURLReadTimeout(45*time.Second),
		chromedp.Flag("host-resolver-rules", "MAP appearance.example.test "+fixture.Listener.Addr().String()+", MAP * ~NOTFOUND"))
	if chrome := os.Getenv("BEACON_TEST_CHROME"); chrome != "" {
		flags = append(flags, chromedp.ExecPath(chrome))
	}
	alloc, closeBrowser := chromedp.NewExecAllocator(ctx, flags...)
	defer closeBrowser()
	tab, closeTab := chromedp.NewContext(alloc, chromedp.WithLogf(func(string, ...any) {}), chromedp.WithErrorf(func(string, ...any) {}))
	defer closeTab()
	chromedp.ListenTarget(tab, func(event any) {
		if e, ok := event.(*network.EventRequestWillBeSent); ok {
			if u := e.Request.URL; (strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")) && !strings.HasPrefix(u, origin+"/") {
				t.Errorf("unexpected browser request: %s", u)
			}
		}
	})
	must(t, chromedp.Run(tab, network.Enable()))
	for _, size := range [][2]int64{{1280, 800}, {390, 844}} {
		for _, theme := range []string{"light", "dark"} {
			name := fmt.Sprintf("%dx%d-%s", size[0], size[1], theme)
			t.Run(name, func(t *testing.T) {
				must(t, chromedp.Run(tab, emulation.SetDeviceMetricsOverride(size[0], size[1], 1, size[0] < 500),
					emulation.SetEmulatedMedia().WithFeatures([]*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: theme}})))
				for _, p := range fixturePages {
					t.Run(p.name, func(t *testing.T) {
						must(t, chromedp.Run(tab, chromedp.Navigate(origin+"/"+p.name)))
						if dir := os.Getenv("BEACON_TEST_SCREENSHOTS"); dir != "" {
							var png []byte
							must(t, chromedp.Run(tab, chromedp.CaptureScreenshot(&png)))
							must(t, os.WriteFile(filepath.Join(dir, p.name+"-"+name+".png"), png, 0o600))
						}
						must(t, chromedp.Run(tab, chromedp.Evaluate(appearanceLayout, nil)))
					})
				}
				must(t, chromedp.Run(tab, chromedp.Evaluate(appearanceContrast, nil)))
			})
		}
	}
}

const appearanceLayout = `(() => {
  const bar = document.querySelector('.site-bar');
  const main = document.querySelector('main');
  if (!bar || !main?.querySelector('h1')) throw Error('Missing bar or page heading');
  if (document.documentElement.scrollWidth > document.documentElement.clientWidth) throw Error('Horizontal overflow');
  const dark = matchMedia('(prefers-color-scheme: dark)').matches;
  const meta = [...document.querySelectorAll('meta[name="theme-color"]')].find(m => matchMedia(m.media).matches);
  if (meta?.content !== (dark ? '#214c42' : '#2a7763')) throw Error('Wrong browser theme color');
  if (getComputedStyle(bar).backgroundColor !== (dark ? 'rgb(33, 76, 66)' : 'rgb(42, 119, 99)')) throw Error('Wrong bar color');
  if (getComputedStyle(document.body).backgroundColor !== (dark ? 'rgb(20, 25, 23)' : 'rgb(243, 244, 245)')) throw Error('Wrong canvas color');
})()`

// Measure resolved tokens, not a duplicated palette: this exercises light-dark()
// in the browser and checks WCAG AA for normal text in each theme.
const appearanceContrast = `(() => {
  const probe = document.body.appendChild(document.createElement('span'));
  const luminance = rgb => {
    const channels = rgb.match(/\d+/g).map(x => {
      const v = x / 255;
      return v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4;
    });
    return .2126 * channels[0] + .7152 * channels[1] + .0722 * channels[2];
  };
  const check = (foreground, background, minimum = 4.5) => {
    probe.style.color = foreground;
    probe.style.backgroundColor = background;
    const styles = getComputedStyle(probe);
    const a = luminance(styles.color), b = luminance(styles.backgroundColor);
    const ratio = (Math.max(a, b) + .05) / (Math.min(a, b) + .05);
    if (!(ratio >= minimum)) throw Error(foreground + ' on ' + background + ': ' + ratio);
  };
  for (const surface of ['canvas', 'panel', 'subtle', 'selected', 'control']) {
    for (const ink of ['ink', 'muted', 'link']) check('var(--' + ink + ')', 'var(--' + surface + ')');
    check('var(--focus)', 'var(--' + surface + ')', 3);
  }
  for (const tone of ['waiting', 'progress', 'done', 'problem']) check('var(--' + tone + '-ink)', 'var(--' + tone + '-bg)');
  for (const fill of ['bar', 'primary', 'primary-hover', 'danger', 'danger-hover']) check('white', 'var(--' + fill + ')');
  probe.remove();
})()`
