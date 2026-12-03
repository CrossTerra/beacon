package actionexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/google"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/vault"
)

const (
	googleFixtureAccount   = "owner@example.test"
	googleFixtureCollector = "111-collector.apps.googleusercontent.com"
	googleFixtureClient    = "222-actions.apps.googleusercontent.com"
	googleFixtureRefresh   = "fixture-read-refresh"
	googleFixtureWrite     = "fixture-write-refresh"
)

func noGoogleError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fixtureGoogleClient(t *testing.T, id string) keychain.Secret {
	t.Helper()
	s, err := keychain.OAuthClient([]byte(`{"installed":{"client_id":"` + id + `","client_secret":"fixture-action-secret"}}`))
	noGoogleError(t, err)
	return s
}

type googleGrantFake struct {
	t             *testing.T
	mode          string
	requests      []string
	readRefreshes int
	consents      []bool
}

func (f *googleGrantFake) consent(write bool, link string) error {
	t := f.t
	f.consents = append(f.consents, write)
	u, err := url.Parse(link)
	noGoogleError(t, err)
	q := u.Query()
	if u.Scheme+"://"+u.Host+u.Path != google.AuthURL || q.Get("login_hint") != googleFixtureAccount || q.Get("client_id") != googleFixtureClient ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("prompt") != "consent" || q.Get("include_granted_scopes") != "" || q.Get("access_type") != "offline" {
		t.Fatal("unexpected consent request")
	}
	scope := strings.Join(googleReadScopes(), " ")
	code := "fixture-read-code"
	if write {
		scope = googleSendScope + " " + google.APIBase + "/auth/" + calendarOwned
		code = "fixture-write-code"
	}
	if q.Get("scope") != scope {
		t.Fatal("unexpected consent scope")
	}
	r, err := url.Parse(q.Get("redirect_uri"))
	noGoogleError(t, err)
	if r.Scheme != "http" || !net.ParseIP(r.Hostname()).Equal(net.IPv4(127, 0, 0, 1)) || r.Path != "/" || r.User != nil {
		t.Fatal("invalid loopback target")
	}
	r.RawQuery = url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
	if f.mode == "denied" {
		r.RawQuery = url.Values{"error": {"access_denied"}, "state": {q.Get("state")}}.Encode()
	}
	client := &http.Client{Transport: &http.Transport{}, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	resp, err := client.Get(r.String())
	noGoogleError(t, err)
	defer resp.Body.Close()
	if resp.StatusCode != 200 && !(f.mode == "denied" && resp.StatusCode == 400) {
		t.Fatal("callback refused")
	}
	return nil
}

func (f *googleGrantFake) handle(r *http.Request) (*http.Response, error) {
	t := f.t
	status, body := 200, ""
	f.requests = append(f.requests, r.Method+" "+r.URL.Host+r.URL.Path)
	writeScope := googleSendScope + " " + google.APIBase + "/auth/" + calendarOwned
	readScope := strings.Join(googleReadScopes(), " ")
	const readAuth = "Bearer fixture-read-access"
	const writeAuth = "Bearer fixture-write-access"
	switch {
	case r.URL.String() == google.TokenURL && r.Method == http.MethodPost:
		noGoogleError(t, r.ParseForm())
		if r.PostForm.Get("client_id") != googleFixtureClient || r.PostForm.Get("client_secret") != "fixture-action-secret" || r.GetBody != nil {
			t.Fatal("bad token request")
		}
		grant := r.PostForm.Get("grant_type")
		var access, refresh, scope string
		switch grant {
		case "authorization_code":
			if r.PostForm.Get("code_verifier") == "" {
				t.Fatal("missing PKCE")
			}
			switch r.PostForm.Get("code") {
			case "fixture-read-code":
				access, refresh, scope = "fixture-read-access", googleFixtureRefresh, readScope
			case "fixture-write-code":
				access, refresh, scope = "fixture-write-access", googleFixtureWrite, writeScope
			default:
				t.Fatal("unexpected code")
			}
			if f.mode == "consent-identity-scope" {
				scope += " openid"
			}
			if f.mode == "reuse-token" {
				refresh = googleFixtureRefresh
			}
		case "refresh_token":
			switch r.PostForm.Get("refresh_token") {
			case googleFixtureRefresh:
				access, scope = "fixture-read-access", readScope
				f.readRefreshes++
				if f.mode == "merged-read" && f.readRefreshes > 1 {
					scope += " " + writeScope
				}
			case googleFixtureWrite:
				access, scope = "fixture-write-access", writeScope
			default:
				t.Fatal("unexpected refresh")
			}
			if f.mode == "scope-missing" {
				scope = ""
			}
			if f.mode == "revoked" {
				status = http.StatusBadRequest
			}
		default:
			t.Fatal("unexpected grant")
		}
		b, err := json.Marshal(map[string]string{"access_token": access, "refresh_token": refresh, "scope": scope, "token_type": "Bearer"})
		noGoogleError(t, err)
		body = string(b)
	case r.URL.String() == googleProfile && r.Method == http.MethodGet:
		if r.Header.Get("Authorization") != readAuth {
			t.Fatal("wrong profile credential")
		}
		body = `{"emailAddress":"owner@example.test"}`
		if f.mode == "profile-mismatch" {
			body = `{"emailAddress":"another@example.test"}`
		}
		if f.mode == "redirect" {
			status = 302
		}
	case r.URL.String() == googleTokenInfo && r.Method == http.MethodPost:
		sub, scope, aud := "1234567890", readScope, googleFixtureClient
		switch r.Header.Get("Authorization") {
		case readAuth:
		case writeAuth:
			scope = writeScope
			switch f.mode {
			case "different-subject":
				sub = "0987654321"
			case "tokeninfo-client-mismatch":
				aud = googleFixtureCollector
			case "tokeninfo-scope-mismatch":
				scope += " openid"
			case "calendar-fallback", "calendar-mismatch", "calendar-no-self":
				sub = ""
			}
		default:
			t.Fatal("tokeninfo did not use a validated access token")
		}
		if r.Body != nil || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Fatal("unexpected tokeninfo request body or content type")
		}
		b, err := json.Marshal(map[string]string{"aud": aud, "azp": aud, "sub": sub, "scope": scope})
		noGoogleError(t, err)
		body = string(b)
	case r.URL.Scheme+"://"+r.URL.Host+r.URL.Path == googlePrimaryEvents && r.Method == http.MethodGet:
		q := r.URL.Query()
		if r.Header.Get("Authorization") != writeAuth || q.Get("fields") != "items(organizer(email,self),attendees(email,self)),nextPageToken" || q.Get("maxResults") != "50" || q.Get("maxAttendees") != "1" {
			t.Fatal("wrong Calendar request")
		}
		body = `{"items":[{"attendees":[{"email":"owner@example.test","self":true}]}]}`
		if f.mode == "calendar-mismatch" {
			body = `{"items":[{"organizer":{"email":"another@example.test","self":true},"attendees":[{"email":"owner@example.test"}]}]}`
		}
		if f.mode == "calendar-no-self" {
			body = `{"items":[{"organizer":{"email":"owner@example.test"}}]}`
		}
		if f.mode == "empty-calendar" {
			t.Fatal("identity check depended on listing events on an empty calendar")
		}
	case r.URL.String() == keychain.GoogleRevokeURL && r.Method == http.MethodPost:
		noGoogleError(t, r.ParseForm())
		if r.PostForm.Get("token") != googleFixtureRefresh || len(r.PostForm) != 1 || r.Header.Get("Authorization") != "" {
			t.Fatal("wrong revocation credential")
		}
		if f.mode == "revoke-fails" {
			status = 503
		}
	default:
		t.Fatal("unexpected Google request")
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{"Location": {googlePrimaryEvents}}}, nil
}

func fixtureGoogleActions(t *testing.T) (*Providers, *googleGrantFake) {
	t.Helper()
	dir := t.TempDir()
	noGoogleError(t, os.Chmod(dir, 0o700))
	j, err := approval.OpenJournal(dir, time.Now(), "")
	noGoogleError(t, err)
	t.Cleanup(func() { _ = j.Close() })
	noGoogleError(t, vault.Create(dir))
	noGoogleError(t, vault.Put(dir, vault.GoogleCollectorClientBinding(googleFixtureAccount), `{"client_id":"`+googleFixtureCollector+`","client_secret":"fixture-collector-secret"}`))
	noGoogleError(t, vault.Put(dir, vault.GoogleCollectorRefreshBinding(googleFixtureAccount), "fixture-collector-refresh"))
	f := &googleGrantFake{t: t}
	s := Settings{Google: &GoogleSettings{Account: googleFixtureAccount}}
	p, err := New(s, dir, nil, func(allowed []string) http.RoundTripper {
		if !reflect.DeepEqual(allowed, []string{"oauth2.googleapis.com:443", "gmail.googleapis.com:443", "www.googleapis.com:443"}) || len(s.Hosts()) != 3 {
			t.Fatal("undeclared Google host")
		}
		return tripFunc(f.handle)
	})
	noGoogleError(t, err)
	return p, f
}

func wantGoogleCode(t *testing.T, err error, want string) {
	t.Helper()
	var r approval.Refusal
	if !errors.As(err, &r) || r.Code != want {
		t.Fatalf("refusal = %v, want %s", err, want)
	}
}

func TestGoogleActionGrantWithEmptyCalendarSealDoctorAndDisconnect(t *testing.T) {
	p, f := fixtureGoogleActions(t)
	f.mode = "empty-calendar"
	g := p.GoogleActions()
	ctx := context.Background()
	wantGoogleCode(t, g.CheckRead(ctx), googleReadMissing)
	grant, err := g.Connect(ctx, fixtureGoogleClient(t, googleFixtureClient), f.consent)
	noGoogleError(t, err)
	defer grant.Close()
	if !reflect.DeepEqual(f.consents, []bool{false, true}) || f.readRefreshes != 2 {
		t.Fatal("expected two consents and a second read refresh")
	}
	var subjectChecks int
	for _, r := range f.requests {
		if r == "POST oauth2.googleapis.com/tokeninfo" {
			subjectChecks++
		}
	}
	if subjectChecks != 2 {
		t.Fatalf("compared %d Google token subjects, want 2", subjectChecks)
	}
	wantGoogleCode(t, g.CheckRead(ctx), googleReadMissing)
	key := bytes.Repeat([]byte{7}, 32)
	noGoogleError(t, grant.Save(ctx, key))
	sealedPath := filepath.Join(g.dir, "write-google.sealed")
	sealed, err := os.ReadFile(sealedPath)
	noGoogleError(t, err)
	if bytes.Contains(sealed, []byte(googleFixtureWrite)) {
		t.Fatal("write grant was not sealed")
	}
	b := g.writeBinding(googleFixtureClient, grant.read)
	w, err := keychain.UnsealActionWrite(g.dir, b, key)
	defer w.Clear()
	noGoogleError(t, err)
	if !w.Same(grant.write) {
		t.Fatal("wrong unsealed grant")
	}
	for _, changed := range []vault.Binding{g.writeBinding(googleFixtureCollector, grant.read), g.writeBinding(googleFixtureClient, grant.write), {Service: "google", Origin: b.Origin, Account: "another@example.test", Workspace: b.Workspace}} {
		if _, err := keychain.UnsealActionWrite(g.dir, changed, key); err == nil {
			t.Fatal("unsealed a foreign binding")
		}
	}
	if _, err := keychain.UnsealActionWrite(g.dir, b, make([]byte, 32)); err == nil {
		t.Fatal("unsealed with wrong key")
	}
	if found, err := keychain.InUnattended(g.dir, w); err != nil || found {
		t.Fatal("write grant in unattended vault")
	}
	// One sealed filename covers the provider. Changing the selected account cannot
	// silently take over that file or disconnect the original account.
	other := newGoogleActions(GoogleSettings{Account: "another@example.test"}, g.dir, func([]string) http.RoundTripper {
		return tripFunc(f.handle)
	})
	wantGoogleCode(t, other.CheckRead(ctx), googleAccountMismatch)
	wantGoogleCode(t, other.Disconnect(ctx), googleAccountMismatch)
	if after, err := os.ReadFile(sealedPath); err != nil || !bytes.Equal(after, sealed) {
		t.Fatal("a different account changed the sealed slot")
	}
	copyKey := bytes.Clone(key)
	if tokens, err := p.WindowTokens(copyKey); err != nil || len(tokens) != 0 || !bytes.Equal(copyKey, make([]byte, 32)) || len(p.Handlers()) != 0 {
		t.Fatal("Google reached action dispatch or window custody")
	}
	// Doctor never opens the write slot; a corrupt sealed file cannot affect the read check.
	noGoogleError(t, os.WriteFile(sealedPath, []byte("corrupt-fixture"), 0600))
	for _, tc := range []struct{ mode, code string }{{"", ""}, {"scope-missing", googleScopeMismatch}, {"profile-mismatch", googleAccountMismatch}, {"revoked", googleUnauthorized}} {
		f.mode = tc.mode
		err := g.CheckRead(ctx)
		if tc.code == "" {
			noGoogleError(t, err)
		} else {
			wantGoogleCode(t, err, tc.code)
		}
	}
	f.mode = ""
	wantGoogleCode(t, func() error {
		_, err := g.Connect(ctx, fixtureGoogleClient(t, googleFixtureClient), f.consent)
		return err
	}(), "google_actions_already_connected")
	noGoogleError(t, g.Disconnect(ctx))
	if _, err := os.Lstat(sealedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("sealed slot remains")
	}
	wantGoogleCode(t, g.CheckRead(ctx), googleReadMissing)
	collector, err := vault.Get(g.dir, vault.GoogleCollectorRefreshBinding(googleFixtureAccount))
	noGoogleError(t, err)
	if collector != "fixture-collector-refresh" || f.requests[len(f.requests)-1] != "POST oauth2.googleapis.com/revoke" {
		t.Fatal("disconnect touched collector or did not revoke")
	}
}

func TestGoogleActionGrantRefusals(t *testing.T) {
	for _, tc := range []struct {
		mode, id, code string
		offline        bool
	}{
		{"same-client", googleFixtureCollector, googleSameClient, true},
		{"same-project", "111-actions.apps.googleusercontent.com", googleSameClient, true},
		{"unverified-project", "unknown.apps.googleusercontent.com", googleSameClient, true},
		{"not-enrolled", googleFixtureClient, googleAccountMismatch, true},
		{"denied", googleFixtureClient, googleUnauthorized, false},
		{"revoked", googleFixtureClient, googleUnauthorized, false},
		{"redirect", googleFixtureClient, googleUnauthorized, false},
		{"consent-identity-scope", googleFixtureClient, googleScopeMismatch, false},
		{"scope-missing", googleFixtureClient, googleScopeMismatch, false},
		{"merged-read", googleFixtureClient, googleScopeMismatch, false},
		{"reuse-token", googleFixtureClient, googleScopeMismatch, false},
		{"profile-mismatch", googleFixtureClient, googleAccountMismatch, false},
		{"different-subject", googleFixtureClient, googleAccountMismatch, false},
		{"tokeninfo-client-mismatch", googleFixtureClient, googleUnauthorized, false},
		{"tokeninfo-scope-mismatch", googleFixtureClient, googleScopeMismatch, false},
		{"calendar-mismatch", googleFixtureClient, googleAccountMismatch, false},
		{"calendar-no-self", googleFixtureClient, googleAccountMismatch, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			p, f := fixtureGoogleActions(t)
			g := p.GoogleActions()
			f.mode = tc.mode
			if tc.mode == "not-enrolled" {
				g.settings.Account = "another@example.test"
			}
			grant, err := g.Connect(context.Background(), fixtureGoogleClient(t, tc.id), f.consent)
			wantGoogleCode(t, err, tc.code)
			if grant != nil || tc.offline && (len(f.consents) != 0 || len(f.requests) != 0) {
				t.Fatal("refusal released a grant or made an unexpected request")
			}
			wantGoogleCode(t, g.CheckRead(context.Background()), googleReadMissing)
			if _, err := os.Lstat(filepath.Join(g.dir, "write-google.sealed")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refusal saved a write slot")
			}
		})
	}
}

func TestGoogleActionGrantWithoutSubjectCanProvePrimaryCalendar(t *testing.T) {
	p, f := fixtureGoogleActions(t)
	f.mode = "calendar-fallback"
	grant, err := p.GoogleActions().Connect(t.Context(), fixtureGoogleClient(t, googleFixtureClient), f.consent)
	noGoogleError(t, err)
	defer grant.Close()
}

func TestGoogleReadProbeDistinguishesVaultFailures(t *testing.T) {
	p, f := fixtureGoogleActions(t)
	g := p.GoogleActions()
	wantGoogleCode(t, g.CheckRead(t.Context()), googleReadMissing)
	invalid, err := keychain.OAuthClient([]byte(`{"installed":{"client_id":"fixture","client_secret":"fixture"}}`))
	noGoogleError(t, err)
	defer invalid.Clear()
	noGoogleError(t, keychain.StoreGoogleActionsRead(g.dir, g.Account(), invalid))
	wantGoogleCode(t, g.CheckRead(t.Context()), googleReadInvalid)
	noGoogleError(t, os.WriteFile(filepath.Join(g.dir, "unattended.kdbx"), []byte("corrupt-fixture"), 0o600))
	if err := g.CheckRead(t.Context()); !errors.Is(err, vault.ErrUnreadable) {
		t.Fatalf("corrupt fixture vault was not reported as unreadable: %v", err)
	}
	if len(f.requests) != 0 {
		t.Fatal("vault conditions must not use the provider")
	}
}

func TestGoogleDisconnectRemovesSlotsOnRemoteFailureAndDoesNotRevokeCollector(t *testing.T) {
	for _, tc := range []string{"revoke-fails", "same-client", "aliased-refresh"} {
		t.Run(tc, func(t *testing.T) {
			p, f := fixtureGoogleActions(t)
			g := p.GoogleActions()
			ctx := context.Background()
			grant, err := g.Connect(ctx, fixtureGoogleClient(t, googleFixtureClient), f.consent)
			noGoogleError(t, err)
			defer grant.Close()
			noGoogleError(t, grant.Save(ctx, make([]byte, 32)))
			f.mode = tc
			if tc == "same-client" {
				noGoogleError(t, vault.Put(g.dir, vault.GoogleCollectorClientBinding(g.Account()), `{"client_id":"`+googleFixtureClient+`","client_secret":"fixture-collector-secret"}`))
				wantGoogleCode(t, g.CheckRead(ctx), googleSameClient)
			} else if tc == "aliased-refresh" {
				noGoogleError(t, vault.Put(g.dir, vault.GoogleCollectorRefreshBinding(g.Account()), googleFixtureRefresh))
			}
			before := len(f.requests)
			wantGoogleCode(t, g.Disconnect(ctx), "google_actions_revoke_unconfirmed")
			if tc != "revoke-fails" && len(f.requests) != before {
				t.Fatal("contacted Google with ambiguous revocation")
			}
			wantGoogleCode(t, g.CheckRead(ctx), googleReadMissing)
			if _, err := os.Stat(filepath.Join(g.dir, "write-google.sealed")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("write file remains")
			}
		})
	}
}

func TestGoogleCalendarWriteScopeSettings(t *testing.T) {
	for _, tc := range []struct{ config, want string }{{"", calendarOwned}, {calendarOwned, calendarOwned}, {calendarEvents, calendarEvents}, {"calendar", ""}} {
		s := Settings{Google: &GoogleSettings{Account: googleFixtureAccount, CalendarScope: tc.config}}
		p, err := New(s, t.TempDir(), nil, nil) // construction does not touch the directory
		if tc.want == "" {
			if err == nil {
				t.Fatal("accepted broad scope")
			}
			continue
		}
		noGoogleError(t, err)
		if got := p.GoogleActions().writeScopes(); !reflect.DeepEqual(got, []string{googleSendScope, google.APIBase + "/auth/" + tc.want}) {
			t.Fatal("wrong write scope")
		}
	}
}
