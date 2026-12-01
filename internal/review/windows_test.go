package review

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/passkey"
)

func windowPreview(t *testing.T, s *Site) func() approval.Proposal {
	t.Helper()
	j := s.journal.(*approval.Journal)
	hash, active, err := approval.PasskeyVault(s.state)
	must(t, err)
	if !active || len(hash) != 32 {
		t.Fatal("fixture enrollment missing")
	}
	s.mac = true
	s.SetResolver(func(p approval.Proposal) (approval.Binding, error) {
		if p.Type == approval.Post {
			return approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: approval.Object{
				"workspace": p.Params["workspace"], "channel": p.Params["channel"], "thread_ts": p.Params["thread_ts"],
			}}, nil
		}
		return approval.Binding{Origin: "https://api.github.com", Account: "github:user:123",
			Destination: approval.Object{"repository_id": int64(456), "pr": int64(23), "base": "main"}}, nil
	})
	s.actions.ApproveWindow = func(f approval.Frozen, cred, key []byte, _ io.Closer, g approval.WindowGrant) error {
		if len(key) != 32 {
			t.Fatal("no opened vault")
		}
		return j.ApproveWindow(f, cred, s.now(), g, func() {}, approval.WindowGuard{
			VaultHash: [32]byte(hash), Changed: func() approval.WindowEnd { return "" },
		})
	}
	return func() approval.Proposal {
		p, err := j.Add(approval.Request{Type: approval.Merge, Reason: "Fixture.", Agent: "fixture", Params: approval.Object{
			"repo": "acme/fixture", "number": int64(23), "base": "main", "head": strings.Repeat("a", 40), "method": "squash",
		}}, approval.PeerLabel{}, start)
		must(t, err)
		return p
	}
}

func windowForm(t *testing.T, s *Site, cookie *http.Cookie, path string, ids []string, status int) string {
	t.Helper()
	r := s.request("POST", path, strings.NewReader(url.Values{"csrf": {s.sessions.active[cookie.Value].csrf}, "id": ids}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, status)
	return w.Body.String()
}

func readWindowOptions(t *testing.T, page string) ceremonyOpts {
	t.Helper()
	_, raw, ok := strings.Cut(page, `id="window-ceremony">`)
	if !ok {
		t.Fatal("missing window ceremony")
	}
	raw, _, _ = strings.Cut(raw, "</script>")
	var opts ceremonyOpts
	must(t, json.Unmarshal([]byte(raw), &opts))
	return opts
}

func TestWindowAndPlainAssertionsCannotCrossOrBothWin(t *testing.T) {
	for _, windowWins := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain wins", true: "window wins"}[windowWins], func(t *testing.T) {
			s, cookie, key, prf := registeredPreview(t)
			add := windowPreview(t, s)
			s.showWindows = true
			p, earlier := add(), add()
			j := s.journal.(*approval.Journal)
			page := windowForm(t, s, cookie, "/freeze", []string{p.ID}, 200)
			plain, win := ceremonyOptions(t, page), readWindowOptions(t, page)
			if plain.Nonce == win.Nonce || plain.Challenge == win.Challenge || !strings.Contains(page, `class="window-button"`) ||
				!strings.Contains(page, "approve every merge requested from this Mac until") || !strings.Contains(page, "1 other pending merge not included") {
				t.Fatal("window grant is not distinct and visible")
			}
			bound := s.held[win.Nonce]
			nonce, err := base64.RawURLEncoding.DecodeString(win.Nonce)
			must(t, err)
			want, err := passkey.WindowChallenge(s.origin.URL(), j.ID(), nonce, bound.items[0].Hash, *bound.window)
			must(t, err)
			if base64.RawURLEncoding.EncodeToString(want) != win.Challenge || bound.items[0].ID != p.ID || len(bound.items) != 1 {
				t.Fatal("window challenge not bound to the one frozen request and scope")
			}
			// A valid assertion/nonce from the wrong route cannot become the other operation.
			postAssertion(t, s, cookie, key, prf, "/approve-window", plain.Nonce, plain.Challenge, 409)
			postAssertion(t, s, cookie, key, prf, "/approve", win.Nonce, win.Challenge, 409)
			// Nor can a signature for the other challenge pass with a route's correct nonce.
			postAssertion(t, s, cookie, key, prf, "/approve-window", win.Nonce, plain.Challenge, 401)
			postAssertion(t, s, cookie, key, prf, "/approve", plain.Nonce, plain.Challenge, 409)
			page = windowForm(t, s, cookie, "/freeze", []string{p.ID}, 200)
			plain, win = ceremonyOptions(t, page), readWindowOptions(t, page)
			postAssertion(t, s, cookie, key, prf, "/approve", plain.Nonce, win.Challenge, 401)
			page = windowForm(t, s, cookie, "/freeze", []string{p.ID}, 200)
			plain, win = ceremonyOptions(t, page), readWindowOptions(t, page)
			if windowWins {
				postAssertion(t, s, cookie, key, prf, "/approve-window", win.Nonce, win.Challenge, 200)
				postAssertion(t, s, cookie, key, prf, "/approve", plain.Nonce, plain.Challenge, 409)
			} else {
				postAssertion(t, s, cookie, key, prf, "/approve", plain.Nonce, plain.Challenge, 200)
				postAssertion(t, s, cookie, key, prf, "/approve-window", win.Nonce, win.Challenge, 409)
			}
			windows, err := j.Windows(start)
			must(t, err)
			if (len(windows) == 1) != windowWins {
				t.Fatalf("unexpected windows: %+v", windows)
			}
			v, _, err := j.Get(p.ID, start)
			must(t, err)
			if v.Status != "approved" || v.Frozen == nil || v.Frozen.Hash != bound.items[0].Hash {
				t.Fatal("the covered proposal was not approved unchanged")
			}
			later := add()
			for _, id := range []string{earlier.ID, later.ID} {
				v, _, err := j.Get(id, start)
				must(t, err)
				if v.Status != "pending" {
					t.Fatal("window affected a different proposal")
				}
			}
			if windowWins {
				r := s.request("GET", "/", nil)
				r.AddCookie(cookie)
				if body := request(s, r).Body.String(); !strings.Contains(body, "Approval window:") || !strings.Contains(body, "End now") {
					t.Fatal("no window banner")
				}
				windowForm(t, s, cookie, "/window/end", []string{p.ID}, 303)
				windows, err := j.Windows(start)
				must(t, err)
				if len(windows) != 0 {
					t.Fatal("End now left a window open")
				}
			}
		})
	}
}

func TestWindowButtonSwitchAndRouteEligibility(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	add := windowPreview(t, s)
	a, b, slack := add(), add(), addPost(t, s)
	for _, tc := range []struct {
		name      string
		show, mac bool
		ids       []string
		status    int
	}{
		{"switch off", s.showWindows, true, []string{a.ID}, 404},
		{"not macOS", true, false, []string{a.ID}, 404},
		{"batch", true, true, []string{a.ID, b.ID}, 409},
		{"slack", true, true, []string{slack.ID}, 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.showWindows, s.mac = tc.show, tc.mac
			page := windowForm(t, s, cookie, "/freeze", tc.ids, 200)
			if strings.Contains(page, "Approve all for 3 hours") || strings.Contains(page, `id="window-ceremony"`) {
				t.Fatal("unexpected window offer")
			}
			plain := ceremonyOptions(t, page)
			postAssertion(t, s, cookie, key, prf, "/approve-window", plain.Nonce, plain.Challenge, tc.status)
		})
	}
	// Report time is wall-clock local, and the exclusion count includes only the requested type.
	if offer := windowOffer(approval.NewWindowGrant(approval.Run, time.Now()), []approval.Proposal{a, b, slack}, ""); !strings.Contains(offer.Grant, "every agent run") || offer.Excluded != "0 other pending agent runs not included." {
		t.Fatalf("incorrect run language: %+v", offer)
	}
}

func TestWindowSwitchRejectsHeldApproval(t *testing.T) {
	s, cookie, key, prf := registeredPreview(t)
	p := windowPreview(t, s)()
	s.showWindows = true
	opts := readWindowOptions(t, windowForm(t, s, cookie, "/freeze", []string{p.ID}, 200))
	item := s.held[opts.Nonce]
	s.showWindows = false
	postAssertion(t, s, cookie, key, prf, "/approve-window", opts.Nonce, opts.Challenge, http.StatusNotFound)
	if err := s.commitApproval(item, make([]byte, 32)); err != approval.ErrTransition {
		t.Fatalf("disabled window commit: got %v, want ErrTransition", err)
	}
	v, _, err := s.journal.Get(p.ID, s.now())
	must(t, err)
	if v.Status != "pending" {
		t.Fatal("disabled window route approved the held proposal")
	}
}
