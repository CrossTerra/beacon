//go:build goexperiment.synctest

package actionexec

import (
	"context"
	"errors"
	"fmt"
	"io"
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
func freezeFixture(t *testing.T, ctx context.Context, dir string, j *approval.Journal, now func() time.Time,
	resolve func(context.Context, approval.Proposal) (approval.Resolved, error), ids []string, diagnostic io.Writer) *httptest.ResponseRecorder {
	t.Helper()
	s, request := freezeSite(t, dir, j, now, resolve, diagnostic)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, request(ids...).WithContext(ctx))
	return w
}

func freezeSite(t *testing.T, dir string, j *approval.Journal, now func() time.Time,
	resolve func(context.Context, approval.Proposal) (approval.Resolved, error), diagnostic io.Writer) (*review.Site, func(...string) *http.Request) {
	t.Helper()
	requireOK(t, os.WriteFile(filepath.Join(dir, "passkeys.json"), []byte(`{"credentials":[{"id":"AQ==","prf_salt":"Ag=="}]}`), 0600))
	o, err := approval.ParseOrigin(approval.LocalOrigin, "")
	requireOK(t, err)
	s := review.New(o, j, now)
	s.SetDiagnostics(diagnostic)
	s.SetState(dir)
	s.SetActions(review.Actions{Resolve: resolve})
	request := func(method, path string, form url.Values, cookie *http.Cookie) *http.Request {
		r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		r.Host, r.RemoteAddr = o.Host(), "127.0.0.1:12345"
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if method == http.MethodPost {
			r.Header.Set("Origin", o.URL())
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		return r
	}
	code, ok := s.IssueOpen()
	if !ok {
		t.Fatal("could not issue fixture session")
	}
	opened := httptest.NewRecorder()
	s.ServeHTTP(opened, request(http.MethodGet, "/open?code="+url.QueryEscape(code), nil, nil))
	if opened.Code != http.StatusSeeOther {
		t.Fatalf("fixture sign-in: %d", opened.Code)
	}
	cookie := opened.Result().Cookies()[0]
	home := httptest.NewRecorder()
	s.ServeHTTP(home, request(http.MethodGet, "/", nil, cookie))
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(home.Body.String())
	if len(csrf) == 0 {
		t.Fatalf("missing fixture form: %d", home.Code)
	}
	return s, func(ids ...string) *http.Request {
		return request(http.MethodPost, "/freeze", url.Values{"csrf": {csrf[1]}, "id": ids}, cookie)
	}
}

type deadlineBody struct{ ctx context.Context }

func (b deadlineBody) Close() error { return nil }
func (b deadlineBody) Read([]byte) (int, error) {
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func TestWindowPreflightProviderReadTimeout(t *testing.T) {
	for _, tc := range []struct {
		name, suffix, want string
		cause              error
		status             int
		whenReady          bool
	}{
		{"account read", "/user", approval.WindowPreflightReadTimeout, approval.ErrWindowPreflightDeadline, 0, false},
		{"dirty base lookup", "/branches/main", approval.WindowPreflightReadTimeout, approval.ErrWindowPreflightDeadline, 0, false},
		{"when-ready gate read", "/graphql", approval.WindowPreflightReadTimeout, approval.ErrWindowPreflightDeadline, 0, true},
		{"refused headers before timeout", "/user", "unavailable", approval.ErrWindowPreflightDeadline, http.StatusUnauthorized, false},
		{"ordinary review deadline", "/user", "unavailable", context.DeadlineExceeded, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Run(func() {
				m := mergeTest(t)
				if tc.suffix == "/branches/main" {
					m.f.mergeableState = "dirty"
				}
				original := m.h.client.Transport
				m.h.client.Transport = tripFunc(func(r *http.Request) (*http.Response, error) {
					if tc.whenReady && strings.HasSuffix(r.URL.Path, "/pulls/140") {
						return jsonReply(200, map[string]any{"number": 140, "state": "open", "merged": false,
							"base": map[string]any{"ref": "main", "sha": m.f.baseSHA, "repo": map[string]any{"id": 456, "full_name": m.p.Params["repo"]}},
							"head": map[string]any{"sha": fixtureHead}}), nil
					}
					if !strings.HasSuffix(r.URL.Path, tc.suffix) {
						return original.RoundTrip(r)
					}
					if tc.status != 0 {
						return &http.Response{StatusCode: tc.status, Body: deadlineBody{r.Context()}}, nil
					}
					<-r.Context().Done()
					return nil, context.Cause(r.Context())
				})
				if tc.whenReady {
					m.p.Params["when_ready"] = true
				}
				ctx, cancel := context.WithTimeoutCause(t.Context(), 12*time.Second, tc.cause)
				defer cancel()
				time.Sleep(time.Second) // the attempt deadline precedes the provider's own deadline
				_, err := m.h.ResolveWindow(ctx, m.p)
				if code, detail := reason(err); code != tc.want || tc.status != 0 && !strings.Contains(detail, "HTTP 401") || m.f.puts != 0 {
					t.Fatalf("got %q (%s) and %d writes, want %q and no writes", code, detail, m.f.puts, tc.want)
				}
			})
		})
	}
}

func TestFreezeProviderDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		actions, reads, vaults       int
		vault, firstGET, wantElapsed time.Duration
		stall, failCredential        bool
		want, stats                  string
	}{
		{name: "two slow vaults", actions: 2, reads: 14, vaults: 2, vault: 13 * time.Second, wantElapsed: 26 * time.Second,
			stats: "vault_ms=26000 vault_ms_max=13000 vault=ok reads=14 read_ms=0 read_ms_max=0 step_max=account batch_ms=26000 outcome=ok code="},
		{name: "ten healthy merges", actions: 10, reads: 70, vaults: 10, vault: 2 * time.Second, wantElapsed: 20 * time.Second,
			stats: "vault_ms=20000 vault_ms_max=2000 vault=ok reads=70 read_ms=0 read_ms_max=0 step_max=account batch_ms=20000 outcome=ok code="},
		{name: "second action stalls", actions: 2, reads: 10, vaults: 2, stall: true, wantElapsed: 12 * time.Second,
			want:  "GitHub reviews: the read deadline expired. Vault 0.0 s · GitHub reads 12.0 s (slowest: reviews)",
			stats: "vault_ms=0 vault_ms_max=0 vault=ok reads=10 read_ms=12000 read_ms_max=12000 step_max=reviews batch_ms=12000 outcome=refused code=unavailable"},
		{name: "whole selection runs out", actions: 2, reads: 10, vaults: 2, vault: 24 * time.Second, firstGET: 10 * time.Second, stall: true,
			wantElapsed: 60 * time.Second, want: "Checking this selection took too long. If reviewing a batch, select fewer actions at once. Vault 48.0 s · GitHub reads 12.0 s (slowest: account)",
			stats: "vault_ms=48000 vault_ms_max=24000 vault=ok reads=10 read_ms=12000 read_ms_max=10000 step_max=account batch_ms=60000 outcome=refused code=unavailable"},
		{name: "credential failure", actions: 2, vaults: 1, failCredential: true, want: "credential_unavailable",
			stats: "vault_ms=0 vault_ms_max=0 vault=failed reads=0 read_ms=0 read_ms_max=0 step_max= batch_ms=0 outcome=refused code=credential_unavailable"},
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
				const readToken = slackReadToken // existing synthetic, token-shaped fixture
				fake := m.h.client.Transport
				m.h.client.Transport = tripFunc(func(r *http.Request) (*http.Response, error) {
					if r.Header.Get("Authorization") != "Bearer "+readToken {
						t.Error("request lacked the fixture token")
					}
					r.Header.Set("Authorization", "Bearer fixture-read")
					res, err := fake.RoundTrip(r)
					if res != nil {
						res.Header.Set("X-Private-Fixture", "private fixture header")
					}
					return res, err
				})
				var tokens []keychain.Secret
				m.h.read = func() (keychain.Secret, error) {
					if len(m.h.preflight.slots) != 1 {
						t.Error("vault did not own one preflight slot")
					}
					time.Sleep(tc.vault)
					read := secret(readToken)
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
						return errors.New("private fixture transport error")
					}
					return nil
				}
				started := time.Now()
				var log strings.Builder
				w := freezeFixture(t, t.Context(), m.h.dir, m.j, m.h.now, m.h.Resolve, ids, &log)
				wantLine := fmt.Sprintf("review_preflight actions=%d vault_reads=%d %s\n", tc.actions, tc.vaults, tc.stats)
				if log.String() != wantLine {
					t.Fatal("expected exactly one fixed-format line with the fixture timings")
				}
				page := w.Body.String()
				if tc.want == "" {
					if w.Code != http.StatusOK || strings.Count(page, `action="/decline"`) != tc.actions ||
						!strings.Contains(page, "Fixture title") || !strings.Contains(page, "fixture-login") || !strings.Contains(page, "CrossTerra/signal") {
						t.Fatalf("batch refused (%d); requests=%d", w.Code, m.f.requests)
					}
				} else if w.Code != http.StatusConflict || !strings.Contains(page, tc.want) || strings.Contains(page, `action="/approve"`) ||
					strings.Contains(page, "private fixture error") || tc.wantElapsed == 60*time.Second && strings.Contains(page, "GitHub reviews:") {
					t.Fatalf("wrong refusal (%d), wanted %q", w.Code, tc.want)
				}
				if tc.want != "" {
					for _, private := range []string{readToken, "CrossTerra/signal", "Fixture title", "fixture-login", githubHost, "private fixture", m.p.ID, "#140"} {
						if strings.Contains(page, private) {
							t.Fatal("refusal exposed fixture data")
						}
					}
				}
				if tc.failCredential && strings.Contains(page, "Vault 0.0 s") {
					t.Fatal("non-timeout refusal gained a timing detail")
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

func TestFreezeTimingExcludesBackgroundMergeLabels(t *testing.T) {
	synctest.Run(func() {
		m := mergeTest(t)
		var opens int
		m.h.read = func() (keychain.Secret, error) {
			opens++
			time.Sleep(3 * time.Second)
			return secret("fixture-read"), nil
		}
		reading, preempted := make(chan struct{}), make(chan struct{})
		m.h.labelClient.Transport = tripFunc(func(r *http.Request) (*http.Response, error) {
			if approval.ReviewTimingFrom(r.Context()) != nil {
				t.Error("background label read inherited a review recorder")
			}
			close(reading)
			<-r.Context().Done()
			close(preempted)
			return nil, r.Context().Err()
		})
		var log strings.Builder
		providers := &Providers{github: m.h}
		providers.SetDiagnostics(&log)
		labels := m.j.OpenMergeLabels()
		worker := providers.NewMergeLabeler(m.j, labels)
		work, stop := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); worker.Run(work) }()
		defer func() { stop(); <-done }()
		synctest.Wait()
		// The startup timer fires only after fake time advances.
		time.Sleep(4 * time.Second)
		select {
		case <-reading:
		default:
			t.Fatal("label read did not start before the review")
		}
		if log.Len() != 0 {
			t.Fatal("background lookup wrote diagnostics")
		}
		w := freezeFixture(t, t.Context(), m.h.dir, m.j, m.h.now, m.h.Resolve, []string{m.p.ID}, &log)
		synctest.Wait()
		select {
		case <-preempted:
		default:
			t.Fatal("review did not preempt the background read")
		}
		const line = "review_preflight actions=1 vault_reads=1 vault_ms=3000 vault_ms_max=3000 vault=ok reads=7 read_ms=0 read_ms_max=0 step_max=account batch_ms=3000 outcome=ok code=\n"
		data := labels.Snapshot()
		if w.Code != http.StatusOK || opens != 2 || len(data.VaultOpens) != 1 || len(data.GitHubReads) != 1 || log.String() != line {
			t.Fatal("worker charges and review timings were not separate")
		}
	})
}

func TestFreezeVaultExitTiming(t *testing.T) {
	for _, tc := range []struct {
		name, vault, outcome, code, detail string
		elapsed                            time.Duration
	}{
		{"timeout", "timeout", "refused", "credential_unavailable", "The vault did not open in time. This Mac may be busy. Vault 30.0 s", 30 * time.Second},
		{"panic", "panic", "refused", "credential_unavailable", "Beacon could not read the vault credential.", time.Second},
		{"cancel", "failed", "cancelled", "unavailable", "The review was canceled.", time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Run(func() {
				m := mergeTest(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				unblock := make(chan struct{})
				read := secret(slackReadToken)
				if tc.name == "panic" {
					defer read.Clear()
				}
				m.h.read = func() (keychain.Secret, error) {
					if tc.name != "timeout" {
						time.Sleep(time.Second)
						if tc.name == "panic" {
							panic("private fixture panic: " + slackReadToken)
						}
						cancel()
					}
					<-unblock
					return read, nil
				}
				var log strings.Builder
				w := freezeFixture(t, ctx, m.h.dir, m.j, m.h.now, m.h.Resolve, []string{m.p.ID}, &log)
				defer func() {
					close(unblock)
					synctest.Wait()
					if tc.name != "panic" {
						assertCleared(t, read)
					}
					if len(m.h.preflight.slots) != 0 {
						t.Error("vault worker leaked a slot")
					}
				}()
				ms := tc.elapsed.Milliseconds()
				want := fmt.Sprintf("review_preflight actions=1 vault_reads=1 vault_ms=%d vault_ms_max=%d vault=%s reads=0 read_ms=0 read_ms_max=0 step_max= batch_ms=%d outcome=%s code=%s\n", ms, ms, tc.vault, ms, tc.outcome, tc.code)
				if log.String() != want || m.f.requests != 0 || (len(m.h.preflight.slots) == 1) != (tc.name != "panic") {
					t.Error("wrong vault timing, read count or slot ownership")
				}
				page := w.Body.String()
				if w.Code != http.StatusConflict || !strings.Contains(page, tc.detail) || strings.Contains(page, "private fixture") ||
					strings.Contains(page, slackReadToken) || (tc.name != "timeout" && strings.Contains(page, "Vault ")) {
					t.Error("wrong vault refusal detail")
				}
			})
		})
	}
}

func TestFreezeEarlyRefusalsDoNotLog(t *testing.T) {
	m := mergeTest(t)
	var log strings.Builder
	s, request := freezeSite(t, m.h.dir, m.j, m.h.now, func(context.Context, approval.Proposal) (approval.Resolved, error) {
		t.Error("early refusal reached the resolver")
		return approval.Resolved{}, errors.New("unexpected resolution")
	}, &log)
	for _, tc := range []struct {
		name   string
		edit   func(*http.Request)
		status int
	}{
		{"nonloopback peer", func(r *http.Request) { r.RemoteAddr = "192.0.2.1:12345" }, http.StatusForbidden},
		{"wrong Host", func(r *http.Request) { r.Host = "wrong.fixture.test" }, http.StatusForbidden},
		{"unexpected login", func(r *http.Request) { r.Header.Set("Tailscale-User-Login", "fixture@example.test") }, http.StatusForbidden},
		{"no session", func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusForbidden},
		{"bad form token", func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("csrf=wrong&id=" + m.p.ID)) }, http.StatusForbidden},
		{"malformed selection", func(r *http.Request) { *r = *request("not-a-proposal") }, http.StatusBadRequest},
		{"no passkey", func(r *http.Request) { requireOK(t, os.Remove(filepath.Join(m.h.dir, "passkeys.json"))) }, http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := request(m.p.ID)
			tc.edit(r)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != tc.status || log.Len() != 0 {
				t.Fatalf("status=%d, diagnostic bytes=%d", w.Code, log.Len())
			}
		})
	}
}

func TestFreezeDiagnosticLimit(t *testing.T) {
	synctest.Run(func() {
		m := mergeTest(t)
		// Saturating the slots refuses the valid request without spending any reads.
		for range cap(m.h.preflight.slots) {
			leave, err := m.h.preflight.enter()
			requireOK(t, err)
			defer leave()
		}
		var log strings.Builder
		s, request := freezeSite(t, m.h.dir, m.j, m.h.now, m.h.Resolve, &log)
		freeze := func() {
			w := httptest.NewRecorder()
			s.ServeHTTP(w, request(m.p.ID))
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "busy") || m.f.requests != 0 || len(m.h.preflight.reads) != 0 {
				t.Fatal("limiter changed the preflight refusal or charged a read")
			}
		}
		for range 12 {
			freeze()
		}
		const busy = "review_preflight actions=1 vault_reads=0 vault_ms=0 vault_ms_max=0 vault=ok reads=0 read_ms=0 read_ms_max=0 step_max= batch_ms=0 outcome=refused code=busy"
		want := strings.Repeat(busy+"\n", 10)
		if log.String() != want {
			t.Fatal("expected ten ordinary lines from the initial burst")
		}
		time.Sleep(time.Minute - time.Millisecond)
		freeze()
		if log.String() != want {
			t.Fatal("limiter admitted a line before the minute elapsed")
		}
		time.Sleep(time.Millisecond)
		freeze()
		freeze()
		if log.String() != want+busy+" review_preflight_dropped=3\n"+busy+"\n" {
			t.Fatal("limiter did not report and reset the drop count on the next line")
		}
	})
}

func TestFreezeSelectionCutsVaultWaitShort(t *testing.T) {
	synctest.Run(func() {
		m := mergeTest(t)
		ids := []string{m.p.ID}
		for range 2 {
			p, err := m.j.Add(m.p.Request, approval.PeerLabel{}, m.at)
			requireOK(t, err)
			ids = append(ids, p.ID)
		}
		reads := 0
		unblock := make(chan struct{})
		late := secret("fixture-read")
		defer func() {
			close(unblock)
			synctest.Wait()
			assertCleared(t, late)
			if len(m.h.preflight.slots) != 0 {
				t.Error("late vault worker leaked its slot")
			}
		}()
		m.h.read = func() (keychain.Secret, error) {
			reads++
			if reads == 3 {
				<-unblock
				return late, nil
			}
			time.Sleep(25 * time.Second)
			return secret("fixture-read"), nil
		}
		var log strings.Builder
		w := freezeFixture(t, t.Context(), m.h.dir, m.j, m.h.now, m.h.Resolve, ids, &log)
		const want = "review_preflight actions=3 vault_reads=3 vault_ms=60000 vault_ms_max=25000 vault=cut_short reads=14 read_ms=0 read_ms_max=0 step_max=account batch_ms=60000 outcome=refused code=unavailable\n"
		if log.String() != want || w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "Checking this selection took too long.") ||
			!strings.Contains(w.Body.String(), "Vault 60.0 s · GitHub reads 0.0 s (slowest: account)") || len(m.h.preflight.slots) != 1 {
			t.Fatal("selection ceiling did not distinguish the shorter vault wait")
		}
	})
}

func TestFreezeDeadlineWithoutDetailAndUnknownTokens(t *testing.T) {
	m := mergeTest(t)
	var log strings.Builder
	w := freezeFixture(t, t.Context(), m.h.dir, m.j, m.h.now, func(ctx context.Context, _ approval.Proposal) (approval.Resolved, error) {
		approval.ReviewTimingFrom(ctx).RecordRead("not_an_allowed_step", time.Second)
		approval.MarkReviewDeadline(ctx)
		return approval.Resolved{}, approval.Refusal{Code: "not_an_allowed_code"}
	}, []string{m.p.ID}, &log)
	const shape = `\Areview_preflight actions=1 vault_reads=0 vault_ms=0 vault_ms_max=0 vault=ok reads=0 read_ms=0 read_ms_max=0 step_max= batch_ms=[0-9]+ outcome=refused code=\n\z`
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), ">Vault 0.0 s</") || !regexp.MustCompile(shape).MatchString(log.String()) {
		t.Fatal("empty detail acquired punctuation, or unknown timing tokens were not ignored")
	}
}

type disconnectedWriter struct {
	*httptest.ResponseRecorder
	cancel context.CancelFunc
}

func (w disconnectedWriter) Write(p []byte) (int, error) {
	w.cancel()
	return 0, io.ErrClosedPipe
}

func TestFreezeDecisionSurvivesDisconnectDuringWrite(t *testing.T) {
	m := mergeTest(t)
	var log strings.Builder
	s, request := freezeSite(t, m.h.dir, m.j, m.h.now, m.h.Resolve, &log)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := disconnectedWriter{httptest.NewRecorder(), cancel}
	s.ServeHTTP(w, request(m.p.ID).WithContext(ctx))
	if w.Code != http.StatusOK || ctx.Err() == nil || !strings.HasSuffix(log.String(), " outcome=ok code=\n") || strings.Count(log.String(), "\n") != 1 {
		t.Fatal("disconnect during the response changed the successful preflight outcome")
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
				var log strings.Builder
				w := freezeFixture(t, t.Context(), s.h.dir, s.j, s.h.now, s.h.Resolve, []string{p.ID}, &log)
				page := w.Body.String()
				var stats string
				switch tc {
				case "slow credential":
					stats = "vault=ok reads=3 read_ms=0 read_ms_max=0 step_max=auth_test batch_ms=13000 outcome=ok code="
					if w.Code != http.StatusOK || attempts != 3 {
						t.Errorf("expected three Slack reads, got %d", attempts)
					}
				case "provider stall":
					stats = "vault=ok reads=1 read_ms=12000 read_ms_max=12000 step_max=auth_test batch_ms=25000 outcome=refused code=slack_unavailable"
					if w.Code != http.StatusConflict || attempts != 1 || !strings.Contains(page, "Slack auth.test: the read deadline expired. Vault 13.0 s · Slack reads 12.0 s (slowest: auth.test)") ||
						strings.Contains(page, slackReadToken) || strings.Contains(page, fixtureChannel) || strings.Contains(page, fixtureUser) || strings.Contains(page, fixtureRoot) {
						t.Error("wrong Slack timeout detail or read count")
					}
				case "credential failure":
					stats = "vault=failed reads=0 read_ms=0 read_ms_max=0 step_max= batch_ms=13000 outcome=refused code=credential_unavailable"
					if w.Code != http.StatusConflict || attempts != 0 || !strings.Contains(page, "credential_unavailable") || strings.Contains(page, "private fixture error") {
						t.Error("wrong Slack credential refusal")
					}
				}
				if log.String() != "review_preflight actions=1 vault_reads=1 vault_ms=13000 vault_ms_max=13000 "+stats+"\n" {
					t.Error("wrong Slack timing line")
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
