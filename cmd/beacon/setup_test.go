package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/review"
	"github.com/CrossTerra/beacon/internal/testfixture/webauthntest"
	"github.com/CrossTerra/beacon/internal/webauthn"
)

func TestSetupRefusesIncompleteUnattendedVault(t *testing.T) {
	dir := previewTemp(t)
	key := filepath.Join(dir, "unattended.keyx")
	must(t, os.WriteFile(key, []byte("interrupted setup fixture"), 0o600))
	a, out, stderr := previewCLI()
	if code := a.main(t.Context(), []string{"setup", "--state-dir", dir, "--origin", "localhost"}); code == 0 ||
		out.Len() != 0 || !strings.Contains(stderr.String(), "incomplete unattended vault") {
		t.Fatalf("partial vault looked ready (exit %d): %s", code, stderr)
	}
	for _, name := range []string{"unattended.kdbx", "settings.json", "setup-code.json"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("setup published %s with no database", name)
		}
	}
}

const setupTestTailURL = "https://box.tail.ts.net"
const setupTestTailLogin = "person@example.test"

func setupTestTailscale(_ context.Context, args ...string) ([]byte, error) {
	switch strings.Join(args, " ") {
	case "status --json":
		return []byte(`{"BackendState":"Running","Self":{"DNSName":"box.tail.ts.net.","UserID":9},"User":{"9":{"LoginName":"person@example.test"}}}`), nil
	case "serve status --json":
		return []byte(`{"TCP":{"443":{"HTTPS":true}},"Web":{"box.tail.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:7317"}}}}}`), nil
	}
	return nil, errors.New("unexpected tailscale invocation")
}

func TestSetupTailscaleThenSwitchOriginOnlyWithConsent(t *testing.T) {
	dir := previewTemp(t)
	a, _, stderr := previewCLI()
	a.tailscale = setupTestTailscale
	setup := func(mode string, input string) int {
		a.stdin = strings.NewReader(input)
		return a.main(t.Context(), []string{"setup", "--state-dir", dir, "--origin", mode})
	}
	if setup("tailscale", "") != 0 {
		t.Fatal(stderr)
	}
	priorOrigin, err := localstate.Load(dir)
	must(t, err)
	cookie := setupTestSession(t, dir, priorOrigin, a.now())
	if setup("localhost", "no\n") == 0 {
		t.Fatal("switch did not require a confirmation")
	}
	old, err := localstate.Load(dir)
	if err != nil || old.URL() != setupTestTailURL {
		t.Fatalf("the declined switch changed the origin: %v %v", old, err)
	}
	checkSetupSession(t, dir, priorOrigin, a.now(), cookie, http.StatusOK)
	file := filepath.Join(dir, "unattended.kdbx")
	info, err := os.Stat(file)
	must(t, err)
	if setup("localhost", "yes\n") != 0 {
		t.Fatal(stderr)
	}
	next, err := localstate.Load(dir)
	if err != nil || next.URL() != approval.LocalOrigin {
		t.Fatalf("switch did not commit: %v %v", next, err)
	}
	// Reopen at the old origin to prove deletion, not just cookie/origin mismatch.
	checkSetupSession(t, dir, priorOrigin, a.now(), cookie, http.StatusUnauthorized)
	info2, err := os.Stat(file)
	must(t, err)
	if !os.SameFile(info, info2) {
		t.Fatal("switch replaced unattended vault")
	}
	if _, reset, err := approval.PasskeyMarks(dir); reset == 0 || err != nil {
		t.Fatalf("switch did not journal a passkey reset: %d, %v", reset, err)
	}
}

func TestSetupPrintsAOneUseCode(t *testing.T) {
	dir := previewTemp(t)
	a, out, stderr := previewCLI()
	if code := a.main(t.Context(), []string{"setup", "--state-dir", dir}); code != 0 {
		t.Fatalf("setup exited %d: %s", code, stderr)
	}
	printed := strings.TrimSpace(out.String())
	raw, err := base64.RawURLEncoding.Strict().DecodeString(printed)
	if err != nil || len(raw) != 32 {
		t.Fatalf("code %q: %v", printed, err)
	}
}

func TestSetupDefersRegistrationForInstaller(t *testing.T) {
	dir := previewTemp(t)
	a, out, stderr := previewCLI()
	if exit := a.main(t.Context(), []string{"setup", "--state-dir", dir, "--origin", "localhost", "--defer-registration"}); exit != 0 {
		t.Fatal(stderr)
	}
	if out.Len() != 0 || strings.Contains(stderr.String(), "/passkeys/new") ||
		!strings.Contains(stderr.String(), "Unattended vault key:") {
		t.Fatal("deferred setup should print the vault note, but no code or link")
	}
	if _, err := os.Lstat(filepath.Join(dir, "setup-code.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deferred setup should not issue any code: %v", err)
	}
	if exit := a.main(t.Context(), []string{"setup", "--state-dir", dir, "--registration-status"}); exit != 0 || out.String() != "needed\n" {
		t.Fatal("initialized installation needs registration:", stderr)
	}
	out.Reset()
	if exit := a.main(t.Context(), []string{"setup", "--state-dir", dir, "--reissue-code"}); exit != 0 {
		t.Fatal("offline reissue failed after deferred setup:", stderr)
	}
	rp := webauthn.RelyingParty{ID: "localhost", Origin: approval.LocalOrigin}
	_, _, _, err := passkey.Begin(dir, rp, strings.TrimSpace(out.String()), a.now())
	must(t, err)
}

func TestBareSetupStillIssuesPasskeyCodeOnInitializedLocalhost(t *testing.T) {
	dir, first := setupSignalApplyFixture(t, nil)
	a, out, stderr := previewCLI()
	a.euid = func() int { return 501 }
	if exit := a.main(t.Context(), []string{"setup", "--state-dir", dir}); exit != 0 {
		t.Fatal("bare setup did not issue a passkey code:", stderr)
	}
	code := strings.TrimSpace(out.String())
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(code)
	if err != nil || len(decoded) != 32 || code == first || strings.Contains(stderr.String(), "input hidden") {
		t.Fatal("bare setup did not issue a new passkey code without a Signal prompt")
	}
	if _, _, _, err := passkey.Begin(dir, webauthn.RelyingParty{ID: "localhost", Origin: approval.LocalOrigin}, code, a.now()); err != nil {
		t.Fatal("the new passkey code was not usable:", err)
	}
}

func TestSetupReissuesOnlyUnderTheOfflineLock(t *testing.T) {
	dir := previewTemp(t)
	dir, err := filepath.EvalSymlinks(dir)
	must(t, err)
	now := time.Now()
	oldCode, err := passkey.Issue(dir, now)
	must(t, err)
	origin, err := approval.ParseOrigin(approval.LocalOrigin, "")
	must(t, err)
	must(t, localstate.Save(dir, origin))
	j, err := approval.OpenJournal(dir, now, "")
	must(t, err)
	defer j.Close()
	rp := webauthn.RelyingParty{ID: "localhost", Origin: approval.LocalOrigin}
	_, _, _, err = passkey.Begin(dir, rp, oldCode, now)
	must(t, err) // model a used code with an unfinished ceremony
	a, out, stderr := previewCLI()
	args := []string{"setup", "--state-dir", dir, "--reissue-code"}
	check := []string{"setup", "--state-dir", dir, "--check-reissue-code"}
	if exit := a.main(t.Context(), check); exit != 0 || out.Len() != 0 {
		t.Fatal("the read-only eligibility check should work without issuing while the service owns the lock")
	}
	if exit := a.main(t.Context(), args); exit == 0 || out.Len() != 0 || !strings.Contains(stderr.String(), errSetupInstanceBusy.Error()) {
		t.Fatal("reissue did not refuse the held instance lock")
	}
	must(t, j.Close())
	stderr.Reset()
	// Recovery must not clean up or replace even an orphaned write vault.
	writeVault := filepath.Join(dir, "write-vault.json")
	const debris = "preserve this fixture"
	must(t, os.WriteFile(writeVault, []byte(debris), 0o600))
	if exit := a.main(t.Context(), args); exit == 0 || out.Len() != 0 {
		t.Fatal("reissue accepted state with an unresolved vault")
	}
	got, err := os.ReadFile(writeVault)
	must(t, err)
	if string(got) != debris {
		t.Fatal("reissue changed the vault")
	}
	must(t, os.Remove(writeVault))
	settings := filepath.Join(dir, "settings.json")
	settingsBefore, err := os.ReadFile(settings)
	must(t, err)
	journalBefore, err := os.ReadFile(filepath.Join(dir, "journal.log"))
	must(t, err)
	stderr.Reset()
	if exit := a.main(t.Context(), args); exit != 0 {
		t.Fatalf("offline reissue failed: %d: %s", exit, stderr)
	}
	newCode := strings.TrimSpace(out.String())
	if newCode == "" || newCode == oldCode || strings.Contains(stderr.String(), newCode) {
		t.Fatal("expected a fresh code on stdout only")
	}
	if _, err := os.Lstat(filepath.Join(dir, "register-pending.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unfinished ceremony was not invalidated: %v", err)
	}
	for file, want := range map[string][]byte{settings: settingsBefore, filepath.Join(dir, "journal.log"): journalBefore} {
		got, err := os.ReadFile(file)
		must(t, err)
		if string(got) != string(want) {
			t.Fatal("reissue changed settings or the journal")
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "unattended.kdbx")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reissue created an unattended vault: %v", err)
	}
	create, assert, _, err := passkey.Begin(dir, rp, newCode, time.Now())
	must(t, err)
	key, err := webauthntest.Generate(webauthntest.AlgES256)
	must(t, err)
	reg, err := key.Register(rp.ID, rp.Origin, create)
	must(t, err)
	asserted, err := key.Assert(rp.ID, rp.Origin, assert, false)
	must(t, err)
	live, err := approval.OpenJournal(dir, time.Now(), "")
	must(t, err)
	defer live.Close()
	must(t, passkey.Finish(dir, rp, passkey.Ceremony{
		ClientDataJSON: reg.ClientDataJSON, AttestationObject: reg.AttestationObject, PRFEnabled: true,
	}, passkey.Ceremony{
		CredentialID: reg.CredentialID, ClientDataJSON: asserted.ClientDataJSON, AuthenticatorData: asserted.AuthenticatorData,
		Signature: asserted.Signature, PRFOutput: make([]byte, 32),
	}, time.Now()))
	out.Reset()
	stderr.Reset()
	if exit := a.main(t.Context(), check); exit == 0 || out.Len() != 0 || !strings.Contains(stderr.String(), passkey.ErrRegistered.Error()) {
		t.Fatal("an enrolled install passed the advisory check")
	}
	must(t, live.Close())
	// The journal, not just the file checked in the normal case, says a passkey is enrolled.
	must(t, os.Remove(filepath.Join(dir, "passkeys.json")))
	must(t, os.Remove(writeVault))
	if exit := a.main(t.Context(), []string{"setup", "--state-dir", dir, "--registration-status"}); exit != 0 || out.String() != "enrolled\n" {
		t.Fatal("the journal's enrollment must suppress automatic reissue:", stderr)
	}
	out.Reset()
	stderr.Reset()
	if exit := a.main(t.Context(), args); exit == 0 || out.Len() != 0 || !strings.Contains(stderr.String(), passkey.ErrRegistered.Error()) {
		t.Fatalf("reissue did not refuse an enrolled passkey: %d: %s", exit, stderr)
	}
}

func TestResetPasskeysThenRegister(t *testing.T) {
	dir := previewTemp(t)
	now := time.Now().UTC()
	code, err := passkey.Issue(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	rp := webauthn.RelyingParty{ID: "localhost", Origin: approval.LocalOrigin}
	createCh, assertCh, _, err := passkey.Begin(dir, rp, code, now)
	if err != nil {
		t.Fatal(err)
	}
	key, err := webauthntest.Generate(webauthntest.AlgES256)
	if err != nil {
		t.Fatal(err)
	}
	created, err := key.Register("localhost", approval.LocalOrigin, createCh)
	if err != nil {
		t.Fatal(err)
	}
	asserted, err := key.Assert("localhost", approval.LocalOrigin, assertCh, false)
	if err != nil {
		t.Fatal(err)
	}
	prf := make([]byte, 32)
	j, err := approval.OpenJournal(dir, now, "")
	must(t, err)
	defer j.Close()
	if err := passkey.Finish(dir, rp, passkey.Ceremony{
		ClientDataJSON: created.ClientDataJSON, AttestationObject: created.AttestationObject, PRFEnabled: true,
	}, passkey.Ceremony{
		ClientDataJSON: asserted.ClientDataJSON, AuthenticatorData: asserted.AuthenticatorData,
		Signature: asserted.Signature, CredentialID: asserted.CredentialID, PRFOutput: prf,
	}, now); err != nil {
		t.Fatal(err)
	}
	must(t, j.Close())
	a, out, stderr := previewCLI()
	o, err := approval.ParseOrigin(approval.LocalOrigin, "")
	must(t, err)
	cookie := setupTestSession(t, dir, o, now)
	if code := a.main(t.Context(), []string{"setup", "--state-dir", dir, "--reset-passkeys"}); code != 0 {
		t.Fatalf("reset exited %d: %s", code, stderr)
	}
	checkSetupSession(t, dir, o, now, cookie, http.StatusUnauthorized)
	next := strings.TrimSpace(out.String())
	if _, err := os.Lstat(filepath.Join(dir, "passkeys.json")); !os.IsNotExist(err) {
		t.Fatal("passkeys.json survived reset")
	}
	createCh, assertCh, _, err = passkey.Begin(dir, rp, next, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	created, err = key.Register("localhost", approval.LocalOrigin, createCh)
	if err != nil {
		t.Fatal(err)
	}
	asserted, err = key.Assert("localhost", approval.LocalOrigin, assertCh, false)
	if err != nil {
		t.Fatal(err)
	}
	j, err = approval.OpenJournal(dir, time.Now(), "")
	must(t, err)
	defer j.Close()
	if err := passkey.Finish(dir, rp, passkey.Ceremony{
		ClientDataJSON: created.ClientDataJSON, AttestationObject: created.AttestationObject, PRFEnabled: true,
	}, passkey.Ceremony{
		ClientDataJSON: asserted.ClientDataJSON, AuthenticatorData: asserted.AuthenticatorData,
		Signature: asserted.Signature, CredentialID: asserted.CredentialID, PRFOutput: append([]byte(nil), prf...),
	}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func setupTestSession(t *testing.T, dir string, o approval.Origin, at time.Time) *http.Cookie {
	t.Helper()
	s := review.New(o, nil, func() time.Time { return at })
	s.SetState(dir)
	code, ok := s.IssueOpen()
	if !ok {
		t.Fatal("no open code")
	}
	w := setupSessionRequest(s, o, "/open?code="+code, nil)
	if w.Code != http.StatusSeeOther || len(w.Result().Cookies()) != 1 {
		t.Fatal("no open session")
	}
	return w.Result().Cookies()[0]
}

func checkSetupSession(t *testing.T, dir string, o approval.Origin, at time.Time, cookie *http.Cookie, want int) {
	t.Helper()
	s := review.New(o, nil, func() time.Time { return at })
	s.SetState(dir)
	if w := setupSessionRequest(s, o, "/settings", cookie); w.Code != want {
		t.Fatalf("session status %d, want %d", w.Code, want)
	}
}

func setupSessionRequest(s *review.Site, o approval.Origin, path string, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, o.URL()+path, nil)
	r.URL.Scheme, r.URL.Host = "", ""
	r.RemoteAddr = "127.0.0.1:9000"
	if o.Secure() {
		r.Header.Set("Tailscale-User-Login", o.TailscaleLogin())
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}
