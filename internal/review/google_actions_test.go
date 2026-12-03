//go:build goexperiment.synctest

package review

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

type fixtureGoogleGrant struct{ saves, clears int }

func (g *fixtureGoogleGrant) Save(ctx context.Context, key []byte) error {
	if ctx.Err() != nil || len(key) != 32 {
		return approval.ErrTransition
	}
	g.saves++
	return nil
}

func (g *fixtureGoogleGrant) Close() { g.clears++ }

func TestGoogleSettingsOnConfiguredOrigins(t *testing.T) {
	for _, origin := range []approval.Origin{makeOrigin(t, approval.LocalOrigin, ""), makeOrigin(t, tailOrigin, login)} {
		t.Run(origin.Host(), func(t *testing.T) { testGoogleSettings(t, origin) })
	}
}

func testGoogleSettings(t *testing.T, origin approval.Origin) {
	synctest.Run(func() {
		s, open, key, prf := registeredPreviewAt(t, origin, func() time.Time { return start })
		defer s.CloseChallenges()
		owner := softSignIn(t, s, key)
		other := softSignIn(t, s, key)
		grant := new(fixtureGoogleGrant)
		stages := make(chan struct{}, 2)
		var disconnects int
		s.SetGoogleActions(GoogleSettings{Account: "owner@example.test", CalendarScope: "calendar.events.owned",
			Connect: func(ctx context.Context, client keychain.Secret, publish func(bool, string) error) (GoogleGrant, error) {
				defer client.Clear()
				for _, write := range []bool{false, true} {
					if err := publish(write, "https://accounts.google.com/o/oauth2/v2/auth?state=fixture-state"); err != nil {
						return nil, err
					}
					select {
					case <-stages:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return grant, nil
			}, Disconnect: func(context.Context) error { disconnects++; return nil },
		})
		const root = "/settings/google"
		startForm := url.Values{"client": {`{"installed":{"client_id":"fixture","client_secret":"fixture-secret"}}`}}
		expectStatus(t, sessionGet(s, open, root), http.StatusForbidden)
		windowForm(t, s, open, root+"/start", startForm, http.StatusForbidden)
		windowForm(t, s, open, root+"/disconnect", nil, http.StatusForbidden)
		if page := getPage(t, s, owner, "/settings"); !strings.Contains(page, `href="/settings/google"`) {
			t.Fatal("configured review origin did not offer Google settings")
		}
		bad := sessionPost(s, owner, root+"/start", startForm)
		bad.Header.Set("Origin", "https://wrong.test")
		expectStatus(t, request(s, bad), http.StatusForbidden)
		if origin.Secure() {
			page := getPage(t, s, owner, root)
			if strings.Contains(page, `action="/settings/google/start"`) || !strings.Contains(page, "on a phone or another device") {
				t.Fatal("remote page did not explain that consent needs the Beacon Mac")
			}
			body := windowForm(t, s, owner, root+"/start", startForm, http.StatusConflict)
			if !strings.Contains(body, "google_actions_use_beacon_device") {
				t.Fatal("start not refused as remote")
			}
			synctest.Wait()
			if s.googlePending != nil {
				t.Fatal("a remote browser started a consent listener")
			}
			probe := googleProbePath(t, page)
			r := s.request(http.MethodGet, probe, nil) // normal tailnet Host and login must not work
			r.AddCookie(owner)
			expectStatus(t, request(s, r), http.StatusNotFound)
			r.Host = googleDeviceHost // spoofed Host behind proxy still refused
			expectStatus(t, request(s, r), http.StatusForbidden)
			r.Header.Del(tailLogin)
			r.RemoteAddr = "192.0.2.1:40000"
			r.Header.Set("X-Forwarded-For", "127.0.0.1")
			expectStatus(t, request(s, r), http.StatusForbidden)
			confirmGoogleProbe(t, s, probe, http.StatusOK)
			confirmGoogleProbe(t, s, probe, http.StatusConflict)
			windowForm(t, s, other, root+"/start", startForm, http.StatusConflict)
			if body := getPage(t, s, owner, root); !strings.Contains(body, `action="/settings/google/start"`) {
				t.Fatal("loopback-verified tailnet browser could not start")
			}
		}
		windowForm(t, s, owner, root+"/start", url.Values{"client": {"not-client-json"}}, http.StatusConflict)
		windowForm(t, s, owner, root+"/start", startForm, http.StatusSeeOther)
		synctest.Wait()
		if body := getPage(t, s, owner, root); !strings.Contains(body, "1. Allow read access") || strings.Contains(body, "fixture-secret") {
			t.Fatal("read consent not shown safely")
		}
		_ = ceremonyOptions(t, windowForm(t, s, owner, root+"/disconnect", nil, http.StatusOK))
		synctest.Wait()
		if body := getPage(t, s, owner, root); !strings.Contains(body, "1. Allow read access") || disconnects != 0 {
			t.Fatal("preparing Disconnect cancelled the active consent")
		}
		if body := getPage(t, s, other, root); strings.Contains(body, "fixture-state") {
			t.Fatal("another browser saw OAuth state")
		}
		windowForm(t, s, other, root+"/verify", nil, http.StatusConflict)
		windowForm(t, s, owner, root+"/verify", nil, http.StatusConflict)
		stages <- struct{}{}
		synctest.Wait()
		if body := getPage(t, s, owner, root); !strings.Contains(body, "2. Allow write access") {
			t.Fatal("write consent not shown")
		}
		stages <- struct{}{}
		synctest.Wait()
		opts := ceremonyOptions(t, windowForm(t, s, owner, root+"/verify", nil, http.StatusOK))
		abandoned := ceremonyOptions(t, windowForm(t, s, owner, root+"/disconnect", nil, http.StatusOK))
		postAssertion(t, s, owner, key, nil, root+"/disconnect-confirm", abandoned.Nonce, opts.Challenge, http.StatusUnauthorized)
		if grant.clears != 0 || disconnects != 0 {
			t.Fatal("unconfirmed Disconnect discarded ready grants")
		}
		postAssertion(t, s, other, key, prf, root+"/save", opts.Nonce, opts.Challenge, http.StatusConflict)
		postAssertion(t, s, owner, key, prf, "/approve", opts.Nonce, opts.Challenge, http.StatusConflict)
		postAssertion(t, s, owner, key, prf, root+"/disconnect-confirm", opts.Nonce, opts.Challenge, http.StatusConflict)
		if grant.saves != 0 {
			t.Fatal("settings saved before assertion")
		}
		postAssertion(t, s, owner, key, prf, root+"/save", opts.Nonce, opts.Challenge, http.StatusOK)
		postAssertion(t, s, owner, key, prf, root+"/save", opts.Nonce, opts.Challenge, http.StatusConflict)
		if grant.saves != 1 || grant.clears != 1 {
			t.Fatal("grant not consumed and cleared exactly once")
		}
		must(t, os.Remove(filepath.Join(s.state, "write-vault.json"))) // Disconnect does not use the write vault.
		windowForm(t, s, owner, root+"/disconnect-confirm", nil, http.StatusConflict)
		body := windowForm(t, s, owner, root+"/disconnect", nil, http.StatusOK)
		if !strings.Contains(body, `"kind":"presence"`) || strings.Contains(body, `"salt":`) || disconnects != 0 {
			t.Fatal("Disconnect must ask for a new assertion without PRF")
		}
		disconnect := ceremonyOptions(t, body)
		postAssertion(t, s, other, key, nil, root+"/disconnect-confirm", disconnect.Nonce, disconnect.Challenge, http.StatusConflict)
		postAssertion(t, s, owner, key, nil, root+"/save", disconnect.Nonce, disconnect.Challenge, http.StatusConflict)
		postAssertion(t, s, owner, key, nil, root+"/disconnect-confirm", disconnect.Nonce, opts.Challenge, http.StatusUnauthorized)
		postAssertion(t, s, owner, key, nil, root+"/disconnect-confirm", disconnect.Nonce, disconnect.Challenge, http.StatusConflict)
		disconnect = ceremonyOptions(t, windowForm(t, s, owner, root+"/disconnect", nil, http.StatusOK))
		postAssertion(t, s, owner, key, nil, root+"/disconnect-confirm", disconnect.Nonce, disconnect.Challenge, http.StatusOK)
		postAssertion(t, s, owner, key, nil, root+"/disconnect-confirm", disconnect.Nonce, disconnect.Challenge, http.StatusConflict)
		if disconnects != 1 {
			t.Fatal("disconnect not called exactly once")
		}
	})
}

func googleProbePath(t *testing.T, page string) string {
	t.Helper()
	_, rest, ok := strings.Cut(page, `href="http://`+googleDeviceHost)
	if !ok {
		t.Fatal("missing device check link")
	}
	path, _, _ := strings.Cut(rest, `"`)
	return path
}

func confirmGoogleProbe(t *testing.T, s *Site, path string, status int) {
	t.Helper()
	r := s.request(http.MethodGet, path, nil)
	r.Host = googleDeviceHost
	r.Header.Del(tailLogin)
	w := request(s, r)
	expectStatus(t, w, status)
	if w.Header().Get("Referrer-Policy") != "no-referrer" || len(w.Result().Cookies()) != 0 {
		t.Fatal("loopback check can leak a cookie or referrer")
	}
}

func TestGoogleDeviceProofExpiresAndIsRevoked(t *testing.T) {
	for _, end := range []string{"before check", "after check", "sign out"} {
		t.Run(end, func(t *testing.T) {
			at := start
			s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, tailOrigin, login), func() time.Time { return at })
			s.SetGoogleActions(GoogleSettings{})
			owner := softSignIn(t, s, key)
			const root = "/settings/google"
			probe := googleProbePath(t, getPage(t, s, owner, root))
			if end == "after check" {
				confirmGoogleProbe(t, s, probe, http.StatusOK)
			}
			if end == "sign out" {
				windowForm(t, s, owner, "/sign-out", url.Values{"session": {"current"}}, http.StatusSeeOther)
			} else {
				at = at.Add(googleDeviceLife)
				body := windowForm(t, s, owner, root+"/start", nil, http.StatusConflict)
				if !strings.Contains(body, "google_actions_use_beacon_device") {
					t.Fatal("expired device proof was accepted")
				}
			}
			confirmGoogleProbe(t, s, probe, http.StatusConflict)
		})
	}
}

func TestGooglePendingGrantsClearOnExpiryCancelAndSignOut(t *testing.T) {
	for _, end := range []string{"expiry", "cancel", "sign-out", "shutdown"} {
		t.Run(end, func(t *testing.T) {
			synctest.Run(func() {
				s, _, key, prf := registeredPreview(t)
				defer s.CloseChallenges()
				owner := softSignIn(t, s, key)
				grant := new(fixtureGoogleGrant)
				s.SetGoogleActions(GoogleSettings{Connect: func(_ context.Context, client keychain.Secret, _ func(bool, string) error) (GoogleGrant, error) {
					client.Clear()
					return grant, nil
				}})
				root := "/settings/google"
				windowForm(t, s, owner, root+"/start", url.Values{"client": {`{"installed":{"client_id":"fixture","client_secret":"fixture-secret"}}`}}, http.StatusSeeOther)
				synctest.Wait()
				opts := ceremonyOptions(t, windowForm(t, s, owner, root+"/verify", nil, http.StatusOK))
				switch end {
				case "expiry":
					time.Sleep(googleSetupLife) // advances the synctest clock; no wall-clock wait
				case "cancel":
					windowForm(t, s, owner, root+"/cancel", nil, http.StatusSeeOther)
				case "sign-out":
					windowForm(t, s, owner, "/sign-out", url.Values{"session": {"current"}}, http.StatusSeeOther)
				case "shutdown":
					s.CloseChallenges()
				}
				synctest.Wait()
				if grant.saves != 0 || grant.clears != 1 {
					t.Fatal("abandoned grant not cleared")
				}
				if end != "sign-out" && end != "shutdown" {
					postAssertion(t, s, owner, key, prf, root+"/save", opts.Nonce, opts.Challenge, http.StatusConflict)
				}
			})
		})
	}
}
