//go:build goexperiment.synctest

package actionexec

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/review"
)

// Use the real /freeze route and provider handlers, with a fixture enrollment, Open session,
// synthetic time and no network. No assertion is needed to render the pending selection.
func freezeFixture(t *testing.T, m *mergeFixture, ids []string) *httptest.ResponseRecorder {
	t.Helper()
	requireOK(t, os.WriteFile(filepath.Join(m.h.dir, "passkeys.json"), []byte(`{"credentials":[{"id":"AQ==","prf_salt":"Ag=="}]}`), 0600))
	o, err := approval.ParseOrigin(approval.LocalOrigin, "")
	requireOK(t, err)
	s := review.New(o, m.j, m.h.now)
	s.SetState(m.h.dir)
	s.SetActions(review.Actions{Resolve: m.h.Resolve})
	call := func(method, path string, form url.Values, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		r.Host, r.RemoteAddr = o.Host(), "127.0.0.1:12345"
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if method == http.MethodPost {
			r.Header.Set("Origin", o.URL())
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	code, ok := s.IssueOpen()
	if !ok {
		t.Fatal("could not issue fixture session")
	}
	opened := call(http.MethodGet, "/open?code="+url.QueryEscape(code), nil, nil)
	if opened.Code != http.StatusSeeOther {
		t.Fatalf("fixture sign-in: %d", opened.Code)
	}
	cookie := opened.Result().Cookies()[0]
	home := call(http.MethodGet, "/", nil, cookie)
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(home.Body.String())
	if len(csrf) == 0 {
		t.Fatalf("missing fixture form: %d", home.Code)
	}
	return call(http.MethodPost, "/freeze", url.Values{"csrf": {csrf[1]}, "id": ids}, cookie)
}

func TestFreezeProviderDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		actions, reads, vaults       int
		vault, firstGET, wantElapsed time.Duration
		stall, failCredential        bool
		want                         string
	}{
		{name: "two slow vaults", actions: 2, reads: 14, vaults: 2, vault: 13 * time.Second, wantElapsed: 26 * time.Second},
		{name: "ten healthy merges", actions: 10, reads: 70, vaults: 10, vault: 2 * time.Second, wantElapsed: 20 * time.Second},
		{name: "second action stalls", actions: 2, reads: 10, vaults: 2, stall: true, wantElapsed: 12 * time.Second,
			want: "GitHub reviews: the read deadline expired"},
		{name: "whole selection runs out", actions: 2, reads: 10, vaults: 2, vault: 24 * time.Second, firstGET: 10 * time.Second, stall: true,
			wantElapsed: 60 * time.Second, want: "Checking this selection took too long. If reviewing a batch, select fewer actions at once."},
		{name: "credential failure", actions: 2, vaults: 1, failCredential: true, want: "credential_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Run(func() {
				m := mergeTest(t)
				ids := []string{m.p.ID}
				for len(ids) < tc.actions {
					p, err := m.j.Add(m.p.Request, approval.PeerLabel{}, m.at)
					requireOK(t, err)
					ids = append(ids, p.ID)
				}
				var tokens []keychain.Secret
				m.h.read = func() (keychain.Secret, error) {
					if len(m.h.preflight.slots) != 1 {
						t.Error("vault did not own one preflight slot")
					}
					time.Sleep(tc.vault)
					read := secret("fixture-read")
					tokens = append(tokens, read)
					if tc.failCredential {
						return read, errors.New("private fixture error")
					}
					return read, nil
				}
				m.f.interrupt = func(r *http.Request) error {
					if m.f.requests == 1 {
						time.Sleep(tc.firstGET)
					}
					if tc.stall && m.f.requests == 10 && strings.HasSuffix(r.URL.Path, "/reviews") {
						<-r.Context().Done()
						return r.Context().Err()
					}
					return nil
				}
				started := time.Now()
				w := freezeFixture(t, m, ids)
				page := w.Body.String()
				if tc.want == "" {
					if w.Code != http.StatusOK || strings.Count(page, `action="/decline"`) != tc.actions {
						t.Fatalf("batch refused (%d); requests=%d", w.Code, m.f.requests)
					}
				} else if w.Code != http.StatusConflict || !strings.Contains(page, tc.want) || strings.Contains(page, `action="/approve"`) ||
					strings.Contains(page, "private fixture error") || tc.wantElapsed == 60*time.Second && strings.Contains(page, "GitHub reviews:") {
					t.Fatalf("wrong refusal (%d), wanted %q", w.Code, tc.want)
				}
				if elapsed := time.Since(started); elapsed != tc.wantElapsed {
					t.Errorf("time %v, want %v", elapsed, tc.wantElapsed)
				}
				if len(tokens) != tc.vaults || m.f.requests != tc.reads || len(m.h.preflight.reads) != tc.reads || len(m.h.preflight.slots) != 0 {
					t.Fatalf("vaults/requests/charges/slots = %d/%d/%d/%d", len(tokens), m.f.requests, len(m.h.preflight.reads), len(m.h.preflight.slots))
				}
				for _, token := range tokens {
					assertCleared(t, token)
				}
				for _, id := range ids {
					v, _, err := m.j.Get(id, m.at)
					requireOK(t, err)
					if v.Status != "pending" || v.Frozen != nil {
						t.Fatal("review changed pending journal state")
					}
				}
			})
		})
	}
}

func assertCleared(t *testing.T, token keychain.Secret) {
	t.Helper()
	h := make(http.Header)
	token.Authorize(h)
	if strings.Trim(h.Get("Authorization"), "\x00") != "Bearer " {
		t.Error("fixture token not cleared")
	}
}

func TestPreflightVaultTimeoutRetainsSlotAndClearsLateCredential(t *testing.T) {
	synctest.Run(func() {
		m := mergeTest(t)
		read := secret("fixture-read")
		returnVault := make(chan struct{})
		m.h.read = func() (keychain.Secret, error) { <-returnVault; return read, nil }
		defer func() {
			close(returnVault)
			synctest.Wait()
			assertCleared(t, read)
			if len(m.h.preflight.slots) != 0 {
				t.Error("vault worker did not release its slot")
			}
		}()
		started := time.Now()
		_, err := m.h.Resolve(approval.WithBoundedCredentialWait(context.Background()), m.p)
		code, detail := reason(err)
		if code != "credential_unavailable" || detail != "The vault did not open in time. This Mac may be busy." || time.Since(started) != 30*time.Second {
			t.Errorf("vault timeout: %q / %q, after %v", code, detail, time.Since(started))
		}
		if len(m.h.preflight.slots) != 1 || len(m.h.preflight.reads) != 0 || m.f.requests != 0 {
			t.Error("timed-out vault lost its slot or charged provider reads")
		}
	})
}

func TestPreflightVaultPanicRefusesAndReleasesSlot(t *testing.T) {
	for _, tc := range []struct {
		name, detail string
		late         bool
	}{
		{"while waiting", "Beacon could not read the vault credential.", false},
		{"after timeout", "The vault did not open in time. This Mac may be busy.", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Run(func() {
				m := mergeTest(t)
				var diagnostic strings.Builder
				(&Providers{github: m.h}).SetDiagnostics(&diagnostic)
				ctx := approval.WithBoundedCredentialWait(context.Background())
				m.h.read = func() (keychain.Secret, error) {
					if tc.late {
						time.Sleep(31 * time.Second)
					}
					panic("fixture panic value must never be disclosed")
				}
				_, err := m.h.Resolve(ctx, m.p)
				code, detail := reason(err)
				if code != "credential_unavailable" || detail != tc.detail || m.f.requests != 0 || len(m.h.preflight.reads) != 0 {
					t.Fatalf("unexpected refusal %q / %q, or provider read after panic", code, detail)
				}
				if tc.late {
					if len(m.h.preflight.slots) != 1 {
						t.Fatal("late reader lost its slot before unwinding")
					}
					time.Sleep(time.Second)
				}
				synctest.Wait()
				if len(m.h.preflight.slots) != 0 || diagnostic.String() != "review_preflight_credential_panic\n" {
					t.Fatal("panic leaked its slot or did not produce exactly the fixed diagnostic")
				}
				read := secret("fixture-read")
				m.h.read = func() (keychain.Secret, error) { return read, nil }
				_, err = m.h.Resolve(ctx, m.p)
				requireOK(t, err)
				if m.f.requests != 7 || len(m.h.preflight.slots) != 0 {
					t.Fatal("later review did not run normally")
				}
				assertCleared(t, read)
			})
		})
	}
}

func TestSlackPreflightVaultAndProviderDeadlines(t *testing.T) {
	for _, tc := range []string{"slow credential", "provider stall", "credential failure"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Run(func() {
				s := slackTest(t)
				p := s.propose(requestPost(fixtureChannel, fixtureRoot), "")
				read := secret(slackReadToken)
				s.h.read = func() (keychain.Secret, error) {
					time.Sleep(13 * time.Second)
					if tc == "credential failure" {
						return read, errors.New("private fixture error")
					}
					return read, nil
				}
				attempts := 0
				s.f.hook = func(r *http.Request) { attempts++ }
				if tc == "provider stall" {
					s.f.interrupt = func(r *http.Request) error {
						<-r.Context().Done()
						return r.Context().Err()
					}
				}
				_, err := s.h.Resolve(approval.WithBoundedCredentialWait(context.Background()), p)
				code, detail := reason(err)
				switch tc {
				case "slow credential":
					requireOK(t, err)
					if attempts != 3 {
						t.Errorf("expected three Slack reads, got %d", attempts)
					}
				case "provider stall":
					if code != "slack_unavailable" || detail != "Slack auth.test: the read deadline expired" || attempts != 1 {
						t.Errorf("wrong Slack timeout: %q / %q, %d calls", code, detail, attempts)
					}
				case "credential failure":
					if code != "credential_unavailable" || detail != "" || attempts != 0 {
						t.Errorf("wrong Slack credential failure: %q / %q, %d calls", code, detail, attempts)
					}
				}
				if len(s.h.preflight.slots) != 0 || len(s.h.preflight.reads) != attempts {
					t.Fatal("Slack preflight leaked a slot or charged different reads")
				}
				assertCleared(t, read)
			})
		})
	}
}

func TestReadBackGetsProviderDeadlineAfterCredential(t *testing.T) {
	t.Run("GitHub", func(t *testing.T) {
		synctest.Run(func() {
			m := mergeTest(t)
			v := m.start()
			requireOK(t, m.j.Unknown(v.ID, "reply_lost", m.at))
			m.f.merged, m.f.state = true, "closed"
			read := secret("fixture-read")
			m.h.read = func() (keychain.Secret, error) { time.Sleep(13 * time.Second); return read, nil }
			requireOK(t, m.h.Recover(t.Context(), m.j, v.ID))
			m.want("executed", "read_back", "", 0)
			if len(m.h.recovery.reads) != 2 || len(m.h.recovery.slots) != 0 {
				t.Fatal("recovery did not release its slot or meter account and pull reads")
			}
			assertCleared(t, read)
		})
	})
	t.Run("Slack", func(t *testing.T) {
		synctest.Run(func() {
			s := slackTest(t)
			v := s.start(s.propose(requestPost(fixtureChannel, fixtureRoot), ""))
			s.f.mode, s.f.hide = "lost", true
			s.run(v)
			s.want(v.ID, "outcome_unknown", "", "")
			s.f.hide = false
			read := secret(slackReadToken)
			s.h.read = func() (keychain.Secret, error) { time.Sleep(13 * time.Second); return read, nil }
			before := len(s.h.recovery.reads)
			requireOK(t, s.h.Reconcile(t.Context(), s.j, v.ID))
			s.want(v.ID, "executed", "read_back", "")
			if len(s.f.posts) != 1 || len(s.h.recovery.reads)-before != 3 || len(s.h.recovery.slots) != 0 {
				t.Fatal("recovery replayed a write or did not release its slot or meter three reads")
			}
			assertCleared(t, read)
		})
	})
}

func TestStandingPreflightOuterDeadlineStillStopsReads(t *testing.T) {
	synctest.Run(func() {
		m := mergeTest(t)
		read := secret("fixture-read")
		m.h.read = func() (keychain.Secret, error) { time.Sleep(13 * time.Second); return read, nil }
		started := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		_, err := m.h.Resolve(ctx, m.p)
		code, detail := reason(err)
		if code != "unavailable" || detail != "" || m.f.requests != 0 || len(m.h.preflight.reads) != 0 || len(m.h.preflight.slots) != 0 {
			t.Fatal("expired dispatch tried a provider read or blamed a provider step")
		}
		if time.Since(started) != 13*time.Second {
			t.Fatal("standing dispatch stopped waiting for the vault before releasing its lock")
		}
		assertCleared(t, read)
	})
}
