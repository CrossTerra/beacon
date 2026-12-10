//go:build goexperiment.synctest

package approvalserve

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/review"
	"github.com/CrossTerra/beacon/internal/testfixture/webauthntest"
)

// waitFixture is the review site wired to a real dispatcher, with an approve-all window whose
// standing attempt holds the dispatcher in a read until the test closes hold.
type waitFixture struct {
	t          *testing.T
	dir        string
	now        func() time.Time
	j          *approval.Journal
	d          *dispatcher
	desk       *review.Site
	key        *webauthntest.Key
	prf        []byte
	cookie     *http.Cookie
	csrf       string
	hold       chan struct{}
	release    func()
	stop       context.CancelFunc
	loopDone   chan error
	covered    string
	individual approval.Proposal
	users      atomic.Int32
	mu         sync.Mutex
	runs       map[string]int
}

func newWaitFixture(t *testing.T, dir string, key *webauthntest.Key, prf []byte) *waitFixture {
	t.Helper()
	f := &waitFixture{t: t, dir: dir, now: windowTestClock(), key: key, prf: prf, hold: make(chan struct{}), runs: make(map[string]int)}
	f.release = sync.OnceFunc(func() { close(f.hold) })
	var err error
	f.j, err = approval.OpenJournal(dir, f.now(), "")
	must(t, err)
	f.j.SetWindowClock(f.now)
	providers, err := actionexec.New(actionexec.Settings{GitHub: &actionexec.GitHubSettings{Origin: "https://github.fixture.test", UserID: 123}}, dir, f.now,
		func([]string) http.RoundTripper {
			return transportFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method+" "+r.URL.Path != "GET /user" || r.Header.Get("Authorization") != "Bearer "+mergeWrite {
					t.Errorf("unexpected provider call: %s %s", r.Method, r.URL.Path)
					return fixtureTransportAnswer(500, "{}")
				}
				f.users.Add(1)
				return fixtureTransportAnswer(200, `{"id":123,"login":"fixture-user","type":"User"}`)
			})
		})
	must(t, err)
	binding := approval.Binding{Origin: "https://api.github.com", Account: "github:user:1",
		Destination: approval.Object{"repository_id": int64(1), "pr": int64(1), "base": "main"}}
	h := windowProviderFixture{resolve: func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
		if p.ID == f.covered {
			<-f.hold // a read that does not return early, such as a vault open already underway
		}
		return approval.Resolved{Binding: binding}, nil
	}, stubHandler: stubHandler{run: func(_ context.Context, j *approval.Journal, v approval.View, _ keychain.Secret) error {
		f.mu.Lock()
		f.runs[v.ID]++
		f.mu.Unlock()
		if !j.ClaimDispatch(v.ID) {
			t.Error("dispatch without its one-shot claim")
		}
		return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Native: "github:merge:" + strings.Repeat("a", 40)}, f.now())
	}}}
	var work context.Context
	work, f.stop = context.WithCancel(context.Background())
	f.d = newDispatcher(work, f.j, f.now, map[approval.Action]actionexec.Handler{approval.Merge: h})
	f.d.windowState = func() (approval.WindowGuard, error) { return f.d.watchWindowFiles(dir) }
	origin, err := approval.ParseOrigin(approval.LocalOrigin, "")
	must(t, err)
	f.desk = review.New(origin, f.j, f.now)
	f.desk.SetState(dir)
	f.desk.SetActions(f.d.controls(providers))

	creds, err := passkey.List(dir)
	must(t, err)
	data, err := passkey.OpenVault(dir, creds[0].ID, bytes.Clone(prf), origin.URL())
	must(t, err)
	must(t, f.d.submitWindowNow(t, func([]byte) (map[approval.Action]keychain.Secret, error) {
		token, err := keychain.FromString("fixture window token")
		return map[approval.Action]keychain.Secret{approval.Merge: token}, err
	}, nil, creds[0].ID, make([]byte, 32), data, nil, approval.NewWindowGrant(f.now())))
	must(t, f.d.wait())
	w, err := f.j.Window(f.now())
	must(t, err)
	merge := approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"repo": "acme/app", "number": int64(1), "base": "main", "head": strings.Repeat("a", 40), "method": "squash"}}
	peer := approval.PeerLabel{Window: &approval.WindowPeer{Sequence: w.Sequence, PID: 15, PIDVersion: 7, UniqueID: 8,
		AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}}
	covered, err := f.j.Add(merge, peer, f.now())
	must(t, err)
	f.covered = covered.ID
	f.individual, err = f.j.Add(merge, approval.PeerLabel{}, f.now())
	must(t, err)

	code, ok := f.desk.IssueOpen()
	if !ok {
		t.Fatal("no open code")
	}
	opened := f.do(context.Background(), http.MethodGet, "/open?code="+url.QueryEscape(code), nil, http.StatusSeeOther)
	f.cookie = opened.Result().Cookies()[0]
	f.csrf = capture(t, f.do(context.Background(), http.MethodGet, "/settings", nil, http.StatusOK).Body.String(), `name="csrf" value="([a-zA-Z0-9_-]+)"`)

	wake := make(chan struct{}, 1)
	f.loopDone = make(chan error, 1)
	go func() { f.loopDone <- f.d.windowLoop(wake) }()
	wake <- struct{}{}
	synctest.Wait()
	if len(f.d.slot) != 1 {
		t.Fatal("the window attempt does not hold the dispatcher")
	}
	return f
}

func (f *waitFixture) close() {
	f.release()
	f.stop()
	must(f.t, <-f.loopDone)
	must(f.t, f.d.wait())
	must(f.t, f.j.Close())
}

func (f *waitFixture) do(ctx context.Context, method, path string, v url.Values, want int) *httptest.ResponseRecorder {
	f.t.Helper()
	w := f.serve(ctx, method, path, v)
	if w.Code != want {
		f.t.Fatalf("%s %s returned HTTP %d, want %d: %s", method, path, w.Code, want, w.Body.String())
	}
	return w
}

func (f *waitFixture) serve(ctx context.Context, method, path string, v url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(v.Encode()))
	r.RemoteAddr = "127.0.0.1:40000"
	r.Host = approval.LocalHost
	if f.cookie != nil {
		r.AddCookie(f.cookie)
	}
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", approval.LocalOrigin)
	}
	w := httptest.NewRecorder()
	f.desk.ServeHTTP(w, r)
	return w
}

// assertion signs the page's challenge with a counter above the stored one, so verifying it is observable.
func (f *waitFixture) assertion(page string) url.Values {
	f.t.Helper()
	var attempt struct{ Challenge, Nonce string }
	must(f.t, json.Unmarshal([]byte(capture(f.t, page, `id="ceremony">(.*?)</script>`)), &attempt))
	b64 := base64.RawURLEncoding
	challenge, err := b64.DecodeString(attempt.Challenge)
	must(f.t, err)
	a, err := f.key.Assert("localhost", approval.LocalOrigin, challenge, true)
	must(f.t, err)
	return url.Values{"csrf": {f.csrf}, "nonce": {attempt.Nonce}, "prf_output": {b64.EncodeToString(f.prf)},
		"client_data_json": {b64.EncodeToString(a.ClientDataJSON)}, "authenticator_data": {b64.EncodeToString(a.AuthenticatorData)},
		"credential_id": {b64.EncodeToString(a.CredentialID)}, "signature": {b64.EncodeToString(a.Signature)}}
}

func (f *waitFixture) approvalForm() url.Values {
	f.t.Helper()
	page := f.do(context.Background(), http.MethodPost, "/freeze", url.Values{"csrf": {f.csrf}, "id": {f.individual.ID}}, http.StatusOK)
	return f.assertion(page.Body.String())
}

func (f *waitFixture) saveForm() url.Values {
	f.t.Helper()
	page := f.do(context.Background(), http.MethodPost, "/settings/begin", url.Values{"csrf": {f.csrf}, "service": {"github-write"}}, http.StatusOK)
	form := f.assertion(page.Body.String())
	form.Set("slot_token", mergeWrite)
	return form
}

// submit posts in the background and checks that the request is waiting, not refused.
func (f *waitFixture) submit(ctx context.Context, path string, form url.Values) <-chan *httptest.ResponseRecorder {
	f.t.Helper()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.serve(ctx, http.MethodPost, path, form) }()
	synctest.Wait()
	select {
	case w := <-done:
		f.t.Fatalf("%s did not wait for the dispatcher: HTTP %d %s", path, w.Code, w.Body.String())
	default:
	}
	if f.d.waiting.Load() != 1 {
		f.t.Fatal("request is not waiting for the dispatcher")
	}
	return done
}

func (f *waitFixture) finished(done <-chan *httptest.ResponseRecorder, want int) string {
	f.t.Helper()
	synctest.Wait()
	select {
	case w := <-done:
		if w.Code != want {
			f.t.Fatalf("HTTP %d, want %d: %s", w.Code, want, w.Body.String())
		}
		return w.Body.String()
	default:
		f.t.Fatal("request is still waiting")
		return ""
	}
}

func (f *waitFixture) signCount() uint32 {
	f.t.Helper()
	creds, err := passkey.List(f.dir)
	must(f.t, err)
	return creds[0].SignCount
}

func (f *waitFixture) individualRuns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.runs[f.individual.ID]
}

func (f *waitFixture) refusedUnused(page string) {
	f.t.Helper()
	if !strings.Contains(page, "busy") || !strings.Contains(page, "was not used") {
		f.t.Fatalf("refusal did not say the approval was not used: %s", page)
	}
	f.untouched()
}

func (f *waitFixture) untouched() {
	f.t.Helper()
	if f.signCount() != 0 {
		f.t.Fatal("the assertion was verified, and so used, although nothing was recorded")
	}
	v, _, err := f.j.Get(f.individual.ID, f.now())
	must(f.t, err)
	if v.Status != "pending" || v.Version != f.individual.Version || v.Frozen != nil || f.individualRuns() != 0 {
		f.t.Fatalf("a refused approval changed the journal: %s v%d", v.Status, v.Version)
	}
}

func TestPasskeyApprovalWaitsForWindowAttempt(t *testing.T) {
	for _, name := range []string{"released", "expired", "browser gone", "shutdown"} {
		t.Run(name, func(t *testing.T) {
			dir := options(t).StateDir
			key, prf := registerFixturePasskey(t, dir)
			synctest.Run(func() {
				f := newWaitFixture(t, dir, key, prf)
				defer f.close()
				form := f.approvalForm()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := f.submit(ctx, "/approve", form)
				switch name {
				case "released":
					time.Sleep(5 * time.Second)
					if f.signCount() != 0 {
						t.Fatal("the assertion was taken before the dispatcher was free")
					}
					f.release()
					f.finished(done, http.StatusOK)
					must(t, f.d.wait())
					v, _, err := f.j.Get(f.individual.ID, f.now())
					must(t, err)
					if v.Status != "executed" || f.individualRuns() != 1 || f.signCount() != 1 {
						t.Fatalf("approval after the wait: %s, %d dispatches", v.Status, f.individualRuns())
					}
					f.mu.Lock()
					covered := f.runs[f.covered]
					f.mu.Unlock()
					if covered != 1 {
						t.Fatal("the window attempt that held the dispatcher did not finish its own start")
					}
					f.do(ctx, http.MethodPost, "/approve", form, http.StatusConflict) // still single-use
				case "expired":
					time.Sleep(2*time.Minute - time.Millisecond)
					synctest.Wait()
					select {
					case <-done:
						t.Fatal("stopped waiting before the assertion expired")
					default:
					}
					time.Sleep(time.Millisecond)
					f.refusedUnused(f.finished(done, http.StatusConflict))
					f.release()
					synctest.Wait()
					f.do(ctx, http.MethodPost, "/approve", form, http.StatusConflict) // expired, never accepted late
					f.untouched()
				case "browser gone":
					time.Sleep(10 * time.Second)
					cancel()
					f.finished(done, http.StatusConflict)
					if f.signCount() != 0 {
						t.Fatal("an abandoned wait used the assertion")
					}
					f.release()
					synctest.Wait()
					f.do(context.Background(), http.MethodPost, "/approve", form, http.StatusOK)
					must(t, f.d.wait())
					if f.individualRuns() != 1 {
						t.Fatal("the same unused assertion did not approve exactly once")
					}
				case "shutdown":
					f.stop()
					page := f.finished(done, http.StatusConflict) // no time passed
					if !strings.Contains(page, "stopped") || f.signCount() != 0 || f.individualRuns() != 0 {
						t.Fatalf("shutdown did not release the waiting approval unused: %s", page)
					}
				}
			})
		})
	}
}

func TestCredentialSaveWaitsForWindowAttempt(t *testing.T) {
	for _, name := range []string{"released", "expired"} {
		t.Run(name, func(t *testing.T) {
			dir := options(t).StateDir
			seedFastVault(t, dir)
			key, prf := registerFixturePasskey(t, dir)
			synctest.Run(func() {
				f := newWaitFixture(t, dir, key, prf)
				defer f.close()
				done := f.submit(context.Background(), "/settings/save", f.saveForm())
				sealed := filepath.Join(dir, "write-github.sealed")
				if name == "released" {
					time.Sleep(time.Minute)
					f.release()
					f.finished(done, http.StatusOK)
					if _, err := os.Stat(sealed); err != nil || f.users.Load() != 1 || f.signCount() != 1 {
						t.Fatalf("save after the wait: %v, %d identity checks", err, f.users.Load())
					}
					return
				}
				time.Sleep(2*time.Minute + time.Second)
				page := f.finished(done, http.StatusConflict)
				if !strings.Contains(page, "was not used") || f.signCount() != 0 || f.users.Load() != 0 {
					t.Fatalf("expired save was not refused unused: %s", page)
				}
				if _, err := os.Stat(sealed); !os.IsNotExist(err) {
					t.Fatal("an expired save wrote the credential")
				}
				b, err := os.ReadFile(filepath.Join(dir, "journal.log"))
				must(t, err)
				if strings.Contains(string(b), "settings_changed") {
					t.Fatal("an expired save recorded a settings change")
				}
			})
		})
	}
}

// Window opening and renewal take the same reserved turn as an individual approval: a renewal
// reserved while the window attempt holds the dispatcher waits for it, then replaces the window,
// and one whose deadline passes first changes nothing.
func TestWindowRenewalWaitsForWindowAttempt(t *testing.T) {
	for _, name := range []string{"released", "expired"} {
		t.Run(name, func(t *testing.T) {
			dir := options(t).StateDir
			key, prf := registerFixturePasskey(t, dir)
			synctest.Run(func() {
				f := newWaitFixture(t, dir, key, prf)
				defer f.close()
				first, err := f.j.Window(f.now())
				must(t, err)
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				defer cancel()
				type reserved struct {
					turn review.DispatchTurn
					err  error
				}
				done := make(chan reserved, 1)
				go func() {
					turn, err := f.d.reserve(ctx)
					done <- reserved{turn, err}
				}()
				synctest.Wait()
				if f.d.waiting.Load() != 1 {
					t.Fatal("the renewal is not waiting for the dispatcher")
				}
				if name == "expired" {
					time.Sleep(2 * time.Minute)
					synctest.Wait()
					if got := <-done; got.err == nil {
						got.turn.Release()
						t.Fatal("the renewal reserved the dispatcher after its deadline")
					}
					w, err := f.j.Window(f.now())
					must(t, err)
					if w == nil || w.Sequence != first.Sequence {
						t.Fatal("an expired renewal changed the window")
					}
					return
				}
				time.Sleep(30 * time.Second)
				f.release()
				synctest.Wait()
				got := <-done
				must(t, got.err)
				creds, err := passkey.List(dir)
				must(t, err)
				origin, err := approval.ParseOrigin(approval.LocalOrigin, "")
				must(t, err)
				data, err := passkey.OpenVault(dir, creds[0].ID, bytes.Clone(prf), origin.URL())
				must(t, err)
				must(t, f.d.submitWindow(got.turn, func([]byte) (map[approval.Action]keychain.Secret, error) {
					token, err := keychain.FromString("fixture window token")
					return map[approval.Action]keychain.Secret{approval.Merge: token}, err
				}, nil, creds[0].ID, make([]byte, 32), data, nil, approval.NewWindowGrant(f.now())))
				got.turn.Release() // taken by the renewal; releasing again does nothing
				must(t, f.d.wait())
				second, err := f.j.Window(f.now())
				must(t, err)
				if second == nil || second.Sequence <= first.Sequence {
					t.Fatal("the renewal did not replace the window after its wait")
				}
			})
		})
	}
}
