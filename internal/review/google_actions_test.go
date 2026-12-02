//go:build goexperiment.synctest

package review

import (
	"context"
	"net/http"
	"net/url"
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

func TestGoogleSettingsRequiresLocalPasskeyAndSeparateAssertion(t *testing.T) {
	synctest.Run(func() {
		s, open, key, prf := registeredPreview(t)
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
		bad := sessionPost(s, owner, root+"/start", startForm)
		bad.Header.Set("Origin", "https://wrong.test")
		expectStatus(t, request(s, bad), http.StatusForbidden)
		windowForm(t, s, owner, root+"/start", url.Values{"client": {"not-client-json"}}, http.StatusConflict)
		windowForm(t, s, owner, root+"/start", startForm, http.StatusSeeOther)
		synctest.Wait()
		if body := getPage(t, s, owner, root); !strings.Contains(body, "1. Allow read access") || strings.Contains(body, "fixture-secret") {
			t.Fatal("read consent not shown safely")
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
		postAssertion(t, s, other, key, prf, root+"/save", opts.Nonce, opts.Challenge, http.StatusConflict)
		postAssertion(t, s, owner, key, prf, "/approve", opts.Nonce, opts.Challenge, http.StatusConflict)
		if grant.saves != 0 {
			t.Fatal("settings saved before assertion")
		}
		postAssertion(t, s, owner, key, prf, root+"/save", opts.Nonce, opts.Challenge, http.StatusOK)
		postAssertion(t, s, owner, key, prf, root+"/save", opts.Nonce, opts.Challenge, http.StatusConflict)
		if grant.saves != 1 || grant.clears != 1 {
			t.Fatal("grant not consumed and cleared exactly once")
		}
		windowForm(t, s, owner, root+"/disconnect", nil, http.StatusOK)
		if disconnects != 1 {
			t.Fatal("disconnect not called exactly once")
		}
	})

	tail, _, key, _ := registeredPreviewAt(t, makeOrigin(t, tailOrigin, login), func() time.Time { return start })
	tail.SetGoogleActions(GoogleSettings{})
	owner := softSignIn(t, tail, key)
	expectStatus(t, sessionGet(tail, owner, "/settings/google"), http.StatusNotFound)
	windowForm(t, tail, owner, "/settings/google/start", nil, http.StatusNotFound)
	windowForm(t, tail, owner, "/settings/google/disconnect", nil, http.StatusNotFound)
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
