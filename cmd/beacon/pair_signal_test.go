package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/vault"
)

const pairingActor = "act_01m6a6ft00e40r2081040g2089"

func pairingToken(suffix string, sample string) string {
	return "sig_01m6a6ft00e40r2081040g20" + suffix + "_" + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(sample, 32)))
}

func pairingKeyID(secret string) string { return "key_" + secret[4:30] }

type pairingFixture struct {
	*verificationFixture
	keys                       [3]string // app, collector, assistant
	bearer                     string
	issued, assistantMe, agent approval.Object
	keepCollector              bool
	status, posts, reads       int
	problem                    string
	problemBody                string
	origin                     string
	boundary                   func(string) error
	dropResponse, breakBody    bool
	capabilityReply            string
	capabilityStatus           int
}

func signalPairingFixture(t *testing.T, keepCollector, rotate bool) *pairingFixture {
	t.Helper()
	f := &pairingFixture{verificationFixture: signalVerificationFixture(t), origin: checkOrigin, keepCollector: keepCollector, status: http.StatusOK,
		bearer: pairingToken("8a", "P"), keys: [3]string{checkAppKey, checkRelayKey, pairingToken("8b", "T")}, capabilityReply: egresstest.CapabilitiesReply(t)}
	if rotate {
		f.bearer = pairingToken("8c", "Q")
		f.keys = [3]string{pairingToken("8d", "U"), pairingToken("8e", "V"), pairingToken("8f", "W")}
	}
	f.appMe["key"] = approval.Object{"id": pairingKeyID(f.keys[0])}
	f.relayMe["key"] = approval.Object{"id": pairingKeyID(f.keys[1])}
	f.grant["id"] = pairingKeyID(f.keys[1])
	appScopes := []string{"read", "write"}
	agent := approval.Object{"id": pairingActor, "handle": "beacon-assistant-fixture", "type": "agent", "works_for": checkPerson, "approval_app": false}
	f.assistantMe = approval.Object{"actor": agent, "scopes": appScopes, "curator": false, "key": approval.Object{"id": pairingKeyID(f.keys[2])}}
	f.agent = approval.Object{}
	for k, v := range agent {
		f.agent[k] = v
	}
	f.agent["deactivated_at"], f.agent["directory"], f.agent["executes"], f.agent["reconciles"] = nil, false, []string{}, []string{}
	role := func(slot, handle, secret string, scopes, grant []string) approval.Object {
		return approval.Object{"actor": approval.Object{"id": slot, "handle": handle},
			"key": approval.Object{"id": pairingKeyID(secret), "secret": secret, "scopes": scopes, "identity_prefixes": grant}}
	}
	f.appMe["actor"].(approval.Object)["handle"] = "beacon-app-fixture"
	f.relayMe["actor"].(approval.Object)["handle"] = "beacon-collector-fixture"
	f.issued = approval.Object{"person": approval.Object{"id": checkPerson, "handle": "fixture"},
		"approval_app": role(checkApp, "beacon-app-fixture", f.keys[0], appScopes, []string{}),
		"assistant":    role(pairingActor, "beacon-assistant-fixture", f.keys[2], appScopes, []string{})}
	if !keepCollector {
		f.issued["collector"] = role(checkRelay, "beacon-collector-fixture", f.keys[1], []string{"read", "write", "relay"}, []string{checkIdentity})
	}
	return f
}

func (f *pairingFixture) code(origin string) string {
	b, err := json.Marshal(approval.Object{"origin": origin, "pair": f.bearer})
	must(f.t, err)
	return "beacon-setup:v2:" + base64.RawURLEncoding.EncodeToString(b)
}

func (f *pairingFixture) transportV2(allowed []string) http.RoundTripper {
	if !reflect.DeepEqual(allowed, []string{"signal.fixture.test:443"}) {
		f.t.Fatal("pairing did not pin egress")
	}
	next := signalCheckTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host != f.origin {
			f.t.Fatal("fixture received a request for an unpinned origin")
		}
		w := httptest.NewRecorder()
		f.serveHTTP(w, r)
		if r.Method == http.MethodPost && f.dropResponse {
			return nil, errors.New("lost fixture response " + f.bearer)
		}
		res := w.Result()
		if r.Method == http.MethodPost && f.breakBody {
			res.Body = io.NopCloser(pairingBrokenBody{})
		}
		return res, nil
	})
	return egresstest.SignalTransport(f.t, f.signalBearers(), next, "pairing")
}

func (f *pairingFixture) signalBearers() egresstest.Bearers {
	return egresstest.Bearers{f.bearer: "pairing_code", f.keys[0]: "approval_app", f.keys[1]: "collector", f.keys[2]: "assistant"}
}

type pairingBrokenBody struct{}

func (pairingBrokenBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func (f *pairingFixture) serveHTTP(w http.ResponseWriter, r *http.Request) {
	path, auth := r.URL.RequestURI(), r.Header.Get("Authorization")
	if r.Method == http.MethodGet && path == approval.SignalCapabilitiesPath {
		if auth != "Bearer "+f.bearer && auth != "Bearer "+f.keys[0] {
			f.t.Error("wrong capability bearer")
			w.WriteHeader(401)
			return
		}
		if f.capabilityReply == "" {
			http.NotFound(w, r)
			return
		}
		if f.capabilityStatus != 0 {
			w.WriteHeader(f.capabilityStatus)
		}
		_, _ = io.WriteString(w, f.capabilityReply)
		return
	}
	if r.Method == http.MethodPost && path == "/api/beacon/pair" {
		f.posts++
		var body struct{ Roles []string }
		want := []string{"collector", "assistant", "approval_app"}
		if f.keepCollector {
			want = want[1:]
		}
		if f.posts != 1 || auth != "Bearer "+f.bearer || r.Header.Get("Content-Type") != "application/json" ||
			json.NewDecoder(r.Body).Decode(&body) != nil || !reflect.DeepEqual(want, body.Roles) {
			f.t.Error("expected exactly one pairing exchange with the selected roles")
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Location", "/must-not-follow")
		w.WriteHeader(f.status)
		if f.status == http.StatusOK {
			_ = json.NewEncoder(w).Encode(f.issued)
		} else if f.problemBody != "" {
			_, _ = io.WriteString(w, f.problemBody)
		} else {
			_ = json.NewEncoder(w).Encode(approval.Object{"error": approval.Object{"code": f.problem, "message": strings.Join(f.keys[:], "/") + f.bearer}})
		}
		return
	}
	f.reads++
	var object approval.Object
	if r.Method == http.MethodGet {
		switch auth {
		case "Bearer " + f.keys[0]:
			object = map[string]approval.Object{"/api/me": f.appMe, "/api/actors/" + checkApp: f.app, "/api/actors/" + checkPerson: f.person}[path]
		case "Bearer " + f.keys[1]:
			if !f.keepCollector {
				object = map[string]approval.Object{"/api/me": f.relayMe, "/api/actors/" + checkRelay: f.relay, "/api/actors/" + checkPerson: f.person,
					checkGrantPath: {"data": []approval.Object{f.grant}, "next_cursor": nil}}[path]
			}
		case "Bearer " + f.keys[2]:
			object = map[string]approval.Object{"/api/me": f.assistantMe, "/api/actors/" + pairingActor: f.agent}[path]
		}
	}
	if object == nil {
		f.t.Error("unexpected verification request")
		w.WriteHeader(500)
		return
	}
	_ = json.NewEncoder(w).Encode(object)
}

func TestPairingCapabilityPrecedesExchange(t *testing.T) {
	full := egresstest.CapabilitiesReply(t)
	for _, tc := range []struct {
		name, reply, reason string
		status              int
	}{
		{"missing", egresstest.CapabilitiesReply(t, "pairing.v2"), "signal_capability_missing: pairing.v2", 0},
		{"claims none", full[:strings.LastIndex(full, `[`)] + `[]}`, "signal_capability_missing: pairing.v2", 0},
		{"format mismatch", strings.Replace(full, fmt.Sprintf(`"formats":[%d]`, buildinfo.ContractFormat), `"formats":[99]`, 1), "contracts_format_mismatch", 0},
		{"503", full, "capability discovery is unavailable (HTTP 503)", http.StatusServiceUnavailable},
		{"oversized", strings.Repeat("x", 8193), "not exchanged", 0},
		{"forged", strings.Replace(full, `"pairing.v2"`, `"pairing.v2","pairing.v2"`, 1), "not exchanged", 0},
		{"older server", "", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := signalApplyFixture(t)
			f := signalPairingFixture(t, false, false)
			f.capabilityReply, f.capabilityStatus = tc.reply, tc.status
			server := egresstest.NewSignalServer(t, f.signalBearers(), http.HandlerFunc(f.serveHTTP), "pairing")
			defer server.Close()
			f.origin = server.URL
			code, text := f.run([]string{"setup", "--pair", "--state-dir", dir}, server.URL, "yes\nyes\n")
			if tc.reason == "" {
				if code != 0 || f.posts != 1 {
					t.Fatalf("legacy pairing failed: %s", text)
				}
				peer, err := approval.LoadSignalPeer(dir, server.URL, checkPerson)
				must(t, err)
				if peer == nil || peer.Status != approval.SignalCapabilitiesUnknown {
					t.Fatalf("older server record = %+v", peer)
				}
				return
			}
			if code == 0 || f.posts != 0 || f.reads != 0 || !strings.Contains(text, tc.reason) || !strings.Contains(text, "original ten-minute validity") {
				t.Fatalf("exchange was not refused before using the code: %s", text)
			}
			if tc.status != 0 && strings.Contains(text, approval.SignalCapabilityMissing) {
				t.Fatal("a failed check reported a missing capability")
			}
		})
	}
}

func (f *pairingFixture) run(args []string, origin, answers string) (int, string) {
	f.t.Helper()
	a, out, stderr := previewCLI()
	a.euid = func() int { return 501 }
	code := f.code(origin)
	a.stdin = strings.NewReader(code + "\n" + answers)
	a.transport = f.transportV2
	a.signalApplyBoundary = f.boundary
	if strings.HasPrefix(f.origin, "http://127.") {
		a.transport = nil // exercise the guarded standard transport against the local fixture
	}
	status := a.main(f.t.Context(), args)
	text := out.String() + stderr.String()
	for _, secret := range append([]string{f.bearer, code, "beacon-setup:v2:"}, f.keys[:]...) {
		if strings.Contains(text, secret) {
			f.t.Fatal("pairing leaked a fixture secret in output")
		}
	}
	return status, text
}

func TestSignalPairingInterruptedBeforeVaultReplacement(t *testing.T) {
	dir, _ := signalApplyFixture(t)
	args := []string{"setup", "--pair", "--state-dir", dir}
	before := readSignalFixture(t, dir, signalDB)
	leaveIncompletePairing(t, dir)
	if !bytes.Equal(before, readSignalFixture(t, dir, signalDB)) {
		t.Fatal("failed publication committed a vault generation")
	}
	p, err := localstate.LoadSignalPreparation(dir)
	must(t, err)
	if p == nil || vault.CheckSignalPairActivation(t.Context(), dir, p.Pair()) == nil {
		t.Fatal("interruption activated the inert preparation")
	}
	if _, err := keychain.ReadSignalAssistant(t.Context(), dir, p.Origin, p.Person, p.AssistantActor); err == nil {
		t.Fatal("interruption exposed the assistant slot")
	}
	f := signalPairingFixture(t, false, true)
	if code, text := f.run(args, checkOrigin, "yes\n"); code != 0 {
		t.Fatal("new code could not complete the inert preparation:", text)
	}
	must(t, vault.CheckSignalPairActivation(t.Context(), dir, p.Pair()))
}

func leaveIncompletePairing(t *testing.T, dir string) {
	t.Helper()
	f := signalPairingFixture(t, false, false)
	interrupted := false
	f.boundary = func(step string) error {
		if step == signalVaultReady {
			interrupted = true
			return errors.New("fixture interrupt")
		}
		return nil
	}
	if code, text := f.run([]string{"setup", "--pair", "--state-dir", dir}, checkOrigin, "yes\nyes\n"); code == 0 || !interrupted {
		t.Fatal("fixture did not stop just before publishing keys:", text)
	}
}

func TestSignalPairingReviewOrigins(t *testing.T) {
	for _, tc := range []struct{ mode, url, login, nextMode, nextURL, nextLogin string }{
		{"localhost", approval.LocalOrigin, "", "tailscale", setupTestTailURL, setupTestTailLogin},
		{"tailscale", setupTestTailURL, setupTestTailLogin, "localhost", approval.LocalOrigin, ""},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			dir, code := setupSignalApplyOrigin(t, seedCLIFixtureVault, tc.mode)
			readKey := enrollSignalApplyFixture(t, dir, code)
			old, err := localstate.Load(dir)
			must(t, err)
			if old.URL() != tc.url || old.TailscaleLogin() != tc.login {
				t.Fatal("setup did not persist the expected review origin")
			}
			args := []string{"setup", "--pair", "--state-dir", dir}
			path := filepath.Join(dir, "passkeys.json")
			original := readSignalFixture(t, dir, "passkeys.json")
			rp, otherRP := "localhost", "box.tail.ts.net"
			if old.Secure() {
				rp, otherRP = otherRP, rp
			}
			wrongRP := bytes.Replace(original, []byte(`"rp_id":"`+rp+`"`), []byte(`"rp_id":"`+otherRP+`"`), 1)
			if bytes.Equal(wrongRP, original) {
				t.Fatal("fixture did not contain the expected RP ID")
			}
			must(t, os.WriteFile(path, wrongRP, 0o600))
			bad := signalPairingFixture(t, false, false)
			if exit, text := bad.run(args, checkOrigin, "yes\nyes\n"); exit == 0 || bad.posts != 0 || !strings.Contains(text, "intact passkey state") {
				t.Fatal("pairing accepted an RP ID from the other origin:", text)
			}
			must(t, os.WriteFile(path, original, 0o600))
			f := signalPairingFixture(t, false, false)
			if exit, text := f.run(args, checkOrigin, "yes\nyes\n"); exit != 0 || f.posts != 1 || f.reads != 8 {
				t.Fatal("fresh pairing failed:", text)
			}
			assertSignalApplyReaders(t, dir, true)
			key := readKey() // pairing did not reset the original passkey
			defer clear(key)
			binding := vault.Binding{Service: "github", Origin: "https://github.fixture.test", Account: "github:user:1"}
			write, err := keychain.FromString("synthetic-provider-write")
			must(t, err)
			defer write.Clear()
			lock, err := approval.LockInstance(dir)
			must(t, err)
			writeErr := keychain.StoreActionWrite(dir, binding, write, key)
			must(t, approval.CloseInstance(dir, lock))
			must(t, writeErr)
			cookie := setupTestSession(t, dir, old, signalSetupTime)
			before := fixtureTree(t, dir)
			journal := filepath.Join(dir, "journal.log")
			switchArgs := []string{"setup", "--state-dir", dir, "--origin", tc.nextMode}
			a, out, stderr := previewCLI()
			a.now = func() time.Time { return signalSetupTime }
			a.euid = func() int { return 501 }
			a.tailscale = func(ctx context.Context, args ...string) ([]byte, error) {
				other, err := approval.LockInstance(dir)
				if !errors.Is(err, approval.ErrLocked) {
					if other != nil {
						approval.CloseInstance(dir, other)
					}
					t.Fatal("origin discovery ran outside the instance lock")
				}
				return setupTestTailscale(ctx, args...)
			}
			a.stdin = strings.NewReader("\n")
			if exit := a.main(t.Context(), switchArgs); exit == 0 || out.Len() != 0 || !strings.Contains(stderr.String(), "[y/N]") || !reflect.DeepEqual(before, fixtureTree(t, dir)) {
				t.Fatal("declining the switch did not preserve the installation:", stderr)
			}
			stderr.Reset()
			a.stdin = strings.NewReader("yes\n")
			if exit := a.main(t.Context(), switchArgs); exit != 0 {
				t.Fatal("confirmed switch failed:", stderr)
			}
			next, err := localstate.Load(dir)
			must(t, err)
			if next.URL() != tc.nextURL || next.TailscaleLogin() != tc.nextLogin {
				t.Fatal("switch saved the wrong review origin")
			}
			for _, name := range []string{"passkeys.json", "write-vault.json", "write-github.sealed"} {
				path := filepath.Join(dir, name)
				if _, err := os.Stat(path); before[path] == "" || !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("switch did not remove %s: %v", name, err)
				}
			}
			checkSetupSession(t, dir, old, signalSetupTime, cookie, http.StatusUnauthorized)
			after := readSignalFixture(t, dir, "journal.log")
			if !bytes.HasPrefix(after, []byte(before[journal])) || !bytes.Contains(after[len(before[journal]):], []byte(`"kind":"origin_changed"`)) {
				t.Fatal("switch did not append an origin change to the original journal")
			}
			for _, name := range []string{signalDB, "unattended.keyx", "signal-onboarding/connection.json"} {
				if string(readSignalFixture(t, dir, name)) != before[filepath.Join(dir, name)] {
					t.Fatalf("switch changed %s", name)
				}
			}
			assertSignalApplyReaders(t, dir, true)
			assistant, err := keychain.ReadSignalAssistant(t.Context(), dir, checkOrigin, checkPerson, pairingActor)
			requirePairingKey(t, assistant, err, f.keys[2])
			newKey := enrollSignalApplyFixture(t, dir, strings.TrimSpace(out.String()))()
			defer clear(newKey)
			if bytes.Equal(key, newKey) {
				t.Fatal("enrollment at the new origin kept the old write-vault key")
			}
		})
	}
}

func TestSignalPairingIncompleteTailnetRefusesSwitchAndCanResume(t *testing.T) {
	dir, code := setupSignalApplyOrigin(t, seedCLIFixtureVault, "tailscale")
	open := enrollSignalApplyFixture(t, dir, code)
	leaveIncompletePairing(t, dir)
	before := fixtureTree(t, dir)
	assertPairedCLIRefusal(t, []string{"setup", "--origin", "localhost"}, "", "yes\n", errSetupPairingIncomplete.Error())
	assertPairedCLIRefusal(t, []string{"setup", "--origin", "tailscale", "--reset-passkeys"}, "", "yes\n", errSetupPairingIncomplete.Error())
	if !reflect.DeepEqual(before, fixtureTree(t, dir)) {
		t.Fatal("refusal changed the incomplete tailnet pair")
	}
	f := signalPairingFixture(t, false, true)
	if exit, text := f.run([]string{"setup", "--pair", "--state-dir", dir}, checkOrigin, "yes\n"); exit != 0 {
		t.Fatal("pairing did not resume at the original review origin:", text)
	}
	key := open()
	clear(key)
}

func requirePairingKey(t *testing.T, key keychain.Secret, err error, expected string) {
	t.Helper()
	defer key.Clear()
	must(t, err)
	want, err := keychain.FromString(expected)
	must(t, err)
	defer want.Clear()
	if !key.Same(want) {
		t.Fatal("vault returned the wrong fixture role key")
	}
}

func TestSignalPairingFreshAndRotation(t *testing.T) {
	dir, _ := signalApplyFixture(t)
	args := []string{"setup", "--pair", "--state-dir", dir}
	f := signalPairingFixture(t, false, false)
	if code, text := f.run(args, checkOrigin, "yes\nyes\n"); code != 0 || f.posts != 1 || f.reads != 8 ||
		!strings.Contains(text, "All three keys") || !strings.Contains(text, checkOrigin) || !strings.Contains(text, "@fixture") {
		t.Fatal("fresh setup did not verify, confirm and save all three roles:", text)
	}
	p, err := localstate.LoadSignalPreparation(dir)
	must(t, err)
	if p == nil || p.Version != 2 || p.AssistantActor != pairingActor || len(p.CollectorConfig(dir).Sources) != 0 {
		t.Fatal("setup did not connect the expected source-free starter")
	}
	check := func(f *pairingFixture) {
		pair := p.Pair()
		key, err := keychain.ReadPreparedSignal(dir, pair, vault.SignalRecordBinding(checkOrigin, checkApp))
		requirePairingKey(t, key, err, f.keys[0])
		key, err = keychain.ReadPreparedSignal(dir, pair, vault.SignalCollectorBinding(checkOrigin, pair.CollectorAccount))
		requirePairingKey(t, key, err, f.keys[1])
		key, err = keychain.ReadSignalAssistant(t.Context(), dir, checkOrigin, checkPerson, pairingActor)
		requirePairingKey(t, key, err, f.keys[2])
		if _, err := keychain.ReadSignalAssistant(t.Context(), dir, checkOrigin, checkPerson, checkApp); err == nil {
			t.Fatal("assistant accessor opened the app slot")
		}
	}
	check(f)
	seedSignalAction(t, dir, true) // rotation must not depend on the original setup-only history
	before := fixtureTree(t, dir)
	f = signalPairingFixture(t, false, true)
	if code, text := f.run(args, checkOrigin, "yes\n"); code != 0 || f.posts != 1 || f.reads != 8 {
		t.Fatal("rotation failed:", text)
	}
	check(f)
	after := fixtureTree(t, dir)
	db := filepath.Join(dir, signalDB)
	if before[db] == after[db] {
		t.Fatal("rotation did not replace the vault generation")
	}
	delete(before, db)
	delete(after, db)
	delete(before, filepath.Join(dir, "signal-peer.json"))
	delete(after, filepath.Join(dir, "signal-peer.json"))
	if !reflect.DeepEqual(before, after) {
		t.Fatal("rotation changed non-vault state")
	}
	for _, contents := range after {
		for _, s := range append([]string{f.bearer}, f.keys[:]...) {
			if strings.Contains(contents, s) {
				t.Fatal("a role secret escaped the encrypted vault")
			}
		}
	}
	before = fixtureTree(t, dir)
	for _, tc := range []struct {
		name, issued, again string
		alter               func(*pairingFixture)
	}{
		{"bad success shape", "has already", "must", func(f *pairingFixture) { delete(f.issued, "assistant") }},
		{"success body read error", "has already", "must", func(f *pairingFixture) { f.breakBody = true }},
		{"connection lost after POST", "may have", "may need to", func(f *pairingFixture) { f.dropResponse = true }},
		{"server error", "may have", "may need to", func(f *pairingFixture) { f.status = http.StatusInternalServerError }},
		{"request timeout", "may have", "may need to", func(f *pairingFixture) { f.status = http.StatusRequestTimeout }},
		{"redirect", "may have", "may need to", func(f *pairingFixture) { f.status = http.StatusTemporaryRedirect }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := signalPairingFixture(t, false, false)
			tc.alter(f)
			code, text := f.run(args, checkOrigin, "yes\n")
			if code == 0 || f.posts != 1 || f.reads != 0 || !strings.Contains(text, "Signal "+tc.issued+" issued") || !strings.Contains(text, "Press Disconnect") ||
				!strings.Contains(text, "This Mac "+tc.again+" be paired again") || !reflect.DeepEqual(before, fixtureTree(t, dir)) {
				t.Fatal("failed exchange did not give recovery guidance and leave state untouched:", text)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		status int
		alter  func(*pairingFixture)
	}{
		{"bad request", http.StatusBadRequest, nil},
		{"forbidden", http.StatusForbidden, nil},
		{"unknown conflict", http.StatusConflict, func(f *pairingFixture) { f.problem = "unrecognized" }},
		{"malformed conflict", http.StatusConflict, func(f *pairingFixture) { f.problemBody = "invalid JSON " + f.bearer }},
		{"unreadable conflict", http.StatusConflict, func(f *pairingFixture) { f.breakBody = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := signalPairingFixture(t, false, false)
			f.status = tc.status
			if tc.alter != nil {
				tc.alter(f)
			}
			code, text := f.run(args, checkOrigin, "yes\n")
			if code == 0 || f.posts != 1 || f.reads != 0 || !strings.Contains(text, fmt.Sprintf("(HTTP %d); nothing changed", tc.status)) ||
				!strings.Contains(text, "Get a new code from the Beacon page") || strings.Contains(text, "Disconnect") ||
				strings.Contains(text, "paired again") || !reflect.DeepEqual(before, fixtureTree(t, dir)) {
				t.Fatal("a harmless refusal did not explain that the existing keys were unchanged:", text)
			}
		})
	}
	for _, person := range []string{"fixture", "other"} {
		f := signalPairingFixture(t, false, false)
		f.issued["person"].(approval.Object)["handle"] = person
		code, text := f.run(args, checkOrigin, "no\n")
		if code == 0 || f.posts != 1 || !strings.Contains(text, "Press Disconnect") || !strings.Contains(text, "must be paired again") || !reflect.DeepEqual(before, fixtureTree(t, dir)) {
			t.Fatal("paired person refusal did not leave the existing vault untouched, with recovery guidance")
		}
	}
	f = signalPairingFixture(t, false, false)
	f.issued["assistant"].(approval.Object)["actor"].(approval.Object)["id"] = checkOther
	if code, text := f.run(args, checkOrigin, "yes\n"); code == 0 || f.posts != 1 || !reflect.DeepEqual(before, fixtureTree(t, dir)) {
		t.Fatal("different assistant actor replaced the original binding:", text)
	}
	for _, origin := range []string{"https://other.fixture.test", "https://Signal.fixture.test", checkOrigin + ":443", checkOrigin + "/", "https://user@signal.fixture.test", "https://sіgnal.fixture.test"} {
		f := signalPairingFixture(t, false, false)
		if code, text := f.run(args, origin, "yes\n"); code == 0 || f.posts != 0 || f.reads != 0 || strings.Contains(text, origin) || !reflect.DeepEqual(before, fixtureTree(t, dir)) {
			t.Fatal("prepared installation did not refuse the differing origin without sending or showing it")
		}
	}
}

func TestSignalPairingRefusalsDoNotSave(t *testing.T) {
	dir, _ := signalApplyFixture(t)
	before := fixtureTree(t, dir)
	for _, tc := range []struct {
		name, origin, pin, person, answers, reason string
		status, posts                              int
		problem                                    string
		edit                                       func(*pairingFixture)
	}{
		{name: "pinned origin", origin: "https://other.fixture.test", pin: checkOrigin, reason: "different Signal origin"},
		{name: "non loopback HTTP", origin: "http://signal.fixture.test", reason: "requires an HTTPS origin"},
		{name: "named localhost", origin: "http://localhost", reason: "literal loopback IP"},
		{name: "declined origin", answers: "no\n", reason: "origin was not confirmed"},
		{name: "lookalike origin", origin: "https://sіgnal.fixture.test", reason: "only ASCII characters"},
		{name: "declined person", answers: "yes\nno\n", reason: "Press Disconnect", posts: 1},
		{name: "wrong person", person: "@other", reason: "Press Disconnect", posts: 1},
		{name: "used expired or disconnected", status: 401, reason: "get a new code from the Beacon page", posts: 1},
		{name: "legacy", status: 409, problem: "legacy_collector", reason: "collector made by an administrator", posts: 1},
		{name: "no identity", status: 409, problem: "no_supported_identity", reason: "no supported identity is attached", posts: 1},
		{name: "too many identities", status: 409, problem: "too_many_identities", reason: "too many supported identities", posts: 1},
		{name: "collision", status: 409, problem: "conflict", reason: "ask an administrator", posts: 1},
		{name: "unexpected", status: 500, reason: "unexpected answer", posts: 1},
		{name: "redirect", status: 307, reason: "unexpected answer", posts: 1},
		{name: "missing role", reason: "unexpected answer", posts: 1, edit: func(f *pairingFixture) { delete(f.issued, "assistant") }},
		{name: "malformed role", reason: "unexpected answer", posts: 1, edit: func(f *pairingFixture) { f.issued["assistant"] = []int{7} }},
		{name: "assistant identity grant", reason: "successful response failed validation", posts: 1, edit: func(f *pairingFixture) {
			f.issued["assistant"].(approval.Object)["key"].(approval.Object)["identity_prefixes"] = []string{checkIdentity}
		}},
		{name: "shared actor", reason: "unexpected answer", posts: 1, edit: func(f *pairingFixture) {
			f.issued["assistant"].(approval.Object)["actor"] = f.issued["approval_app"].(approval.Object)["actor"]
		}},
		{name: "assistant wrong type", reason: "assistant:", posts: 1, edit: func(f *pairingFixture) { f.assistantMe["actor"].(approval.Object)["type"] = "integration" }},
		{name: "assistant wrong owner", reason: "assistant:", posts: 1, edit: func(f *pairingFixture) { f.assistantMe["actor"].(approval.Object)["works_for"] = checkOther }},
		{name: "assistant wrong scopes", reason: "assistant:", posts: 1, edit: func(f *pairingFixture) { f.assistantMe["scopes"] = []string{"read", "write", "relay"} }},
		{name: "app wrong scopes", reason: "approval app:", posts: 1, edit: func(f *pairingFixture) { f.appMe["scopes"] = []string{"read"} }},
		{name: "collector wrong scopes", reason: "collector:", posts: 1, edit: func(f *pairingFixture) { f.relayMe["scopes"] = []string{"read", "write"} }},
		{name: "collector wrong grant", reason: "exact supported identities", posts: 1, edit: func(f *pairingFixture) { f.grant["identity_prefixes"] = []string{"email:*"} }},
		{name: "wrong key claim", reason: "issued key does not match", posts: 1, edit: func(f *pairingFixture) { f.assistantMe["key"] = approval.Object{"id": checkRelayKeyID} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := signalPairingFixture(t, false, false)
			if tc.edit != nil {
				tc.edit(f)
			}
			if tc.status != 0 {
				f.status, f.problem = tc.status, tc.problem
			}
			args := []string{"setup", "--pair", "--state-dir", dir}
			if tc.pin != "" {
				args = append(args, "--signal-origin", tc.pin)
			}
			if tc.person != "" {
				args = append(args, "--person", tc.person)
			}
			origin, answers := tc.origin, tc.answers
			if origin == "" {
				origin = checkOrigin
			}
			if answers == "" {
				answers = "yes\nyes\n"
			}
			code, text := f.run(args, origin, answers)
			if code == 0 || f.posts != tc.posts || !strings.Contains(text, tc.reason) || !reflect.DeepEqual(before, fixtureTree(t, dir)) ||
				(tc.posts == 0 || tc.status != 0 || tc.person != "") && f.reads != 0 ||
				(tc.status == 401 || tc.status == 409) && strings.Contains(text, "Press Disconnect") ||
				tc.name == "lookalike origin" && strings.Contains(text, origin) {
				t.Fatal("refusal made unexpected requests, saved state or missed the expected guidance:", text)
			}
		})
	}
}

func TestSignalPairingLegacyWildcardCollectorIsUntouched(t *testing.T) {
	dir, code := signalApplyFixture(t)
	open := enrollSignalApplyFixture(t, dir, code)
	passkeyBefore := open()
	defer clear(passkeyBefore)
	collector, _ := seedLegacyPairingCollector(t, dir)
	settings := []byte(`{"signal":{"origin":"` + checkOrigin + `","actor_id":"` + checkApp + `","person_id":"` + checkPerson + `","handle":"fixture"}}`)
	must(t, os.WriteFile(filepath.Join(dir, "action-providers.json"), settings, 0o600))
	must(t, vault.Put(dir, vault.SignalRecordBinding(checkOrigin, checkApp), checkAppKey))
	home, err := os.UserHomeDir()
	must(t, err)
	before := fixtureTree(t, home)
	f := signalPairingFixture(t, true, true)
	f.grant["identity_prefixes"] = []string{"email:*"} // this grant must not be inspected
	f.keys[1] = checkRelayKey
	args := []string{"setup", "--state-dir", dir, "--pair"}
	if code, _ := f.run(args, "https://other.fixture.test", "yes\n"); code == 0 || f.posts != 0 || f.reads != 0 || !reflect.DeepEqual(before, fixtureTree(t, home)) {
		t.Fatal("legacy collector origin did not pin the exchange")
	}
	if code, text := f.run(args, checkOrigin, "yes\n"); code != 0 || f.posts != 1 || f.reads != 5 {
		t.Fatal("legacy pairing did not verify only app and assistant:", text)
	}
	key, err := keychain.ReadBound(dir, collector)
	requirePairingKey(t, key, err, checkRelayKey)
	key, err = keychain.ReadBound(dir, vault.SignalRecordBinding(checkOrigin, checkApp))
	requirePairingKey(t, key, err, f.keys[0])
	key, err = keychain.ReadSignalAssistant(t.Context(), dir, checkOrigin, checkPerson, pairingActor)
	requirePairingKey(t, key, err, f.keys[2])
	after := fixtureTree(t, home)
	delete(before, filepath.Join(dir, signalDB))
	delete(after, filepath.Join(dir, signalDB))
	delete(after, filepath.Join(dir, "signal-peer.json"))
	if !reflect.DeepEqual(before, after) {
		t.Fatal("legacy pairing changed non-vault bytes")
	}
	opened := open()
	defer clear(opened)
	if !bytes.Equal(passkeyBefore, opened) {
		t.Fatal("pairing changed the key unlocked by the existing passkey")
	}
}

func seedLegacyPairingCollector(t *testing.T, dir string) (vault.Binding, string) {
	t.Helper()
	return seedLegacyPairingCollectorAt(t, dir, checkOrigin)
}

func seedLegacyPairingCollectorAt(t *testing.T, dir, origin string) (vault.Binding, string) {
	t.Helper()
	path, err := config.DefaultPath()
	must(t, err)
	must(t, os.MkdirAll(filepath.Dir(path), 0o700))
	body := []byte("# keep the operator's formatting\nsignal: {url: " + origin + "}\nperson: {handle: '@fixture'}\nrules: rules.yaml\nstate: state\nmode: send\nsources: []\n")
	must(t, os.WriteFile(path, body, 0o600))
	must(t, os.WriteFile(filepath.Join(filepath.Dir(path), "rules.yaml"), []byte("rules: []\n"), 0o600))
	must(t, os.Mkdir(filepath.Join(filepath.Dir(path), "state"), 0o700))
	must(t, os.WriteFile(filepath.Join(filepath.Dir(path), "state", "cursor-github.json"), []byte("{\"fixture\":3}\n"), 0o600))
	cfg, err := config.Parse(body)
	must(t, err)
	collector := collectorBindings(cfg)[cfg.KeychainAccount()]
	must(t, vault.Put(dir, collector, checkRelayKey))
	return collector, path
}

func TestSignalPairingLegacyPublishesSettingsAfterKeys(t *testing.T) {
	dir, _ := signalApplyFixture(t)
	collector, configPath := seedLegacyPairingCollector(t, dir)
	home, err := os.UserHomeDir()
	must(t, err)
	before := fixtureTree(t, home)
	args := []string{"setup", "--pair", "--state-dir", dir}
	for _, tc := range []struct {
		name, answer, want string
		posts, reads       int
		edit               func(*pairingFixture)
	}{
		{"declined person", "no\n", "Press Disconnect", 1, 5, nil},
		{"failed save", "yes\n", "could not confirm Signal setup", 1, 5, func(f *pairingFixture) {
			f.boundary = func(step string) error {
				if step == signalVaultReady {
					return errors.New("fixture write failure")
				}
				return nil
			}
		}},
		{"unrequested collector", "yes\n", "successful response failed validation", 1, 0, func(f *pairingFixture) {
			f.issued["collector"] = nil // even an explicitly null field is unexpected
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := signalPairingFixture(t, true, true)
			if tc.edit != nil {
				tc.edit(f)
			}
			if code, text := f.run(args, checkOrigin, tc.answer); code == 0 || f.posts != tc.posts || f.reads != tc.reads ||
				!strings.Contains(text, tc.want) || !reflect.DeepEqual(before, fixtureTree(t, home)) {
				t.Fatal("legacy refusal wrote settings or credentials, or gave the wrong refusal:", text)
			}
		})
	}
	f := signalPairingFixture(t, true, true)
	if code, text := f.run(append(append([]string{}, args...), "--person", "@other"), checkOrigin, "yes\n"); code == 0 || f.posts != 0 || !strings.Contains(text, "does not match the configured collector person") {
		t.Fatal("legacy person conflict was not explained before sending:", text)
	}
	alt := filepath.Join(filepath.Dir(configPath), "other.yaml")
	must(t, os.WriteFile(alt, []byte(before[configPath]), 0o600))
	t.Setenv("BEACON_CONFIG", alt)
	// Make the two candidate paths distinct even on platforms where the default config is outside state.
	local := filepath.Join(dir, "config.yaml")
	if local != configPath {
		must(t, os.WriteFile(local, []byte(before[configPath]), 0o600))
	}
	if code, text := f.run(args, checkOrigin, "yes\n"); code == 0 || f.posts != 0 || !strings.Contains(text, "both the standard collector config and the state directory config are present") {
		t.Fatal("ambiguous legacy configuration was not explained before sending:", text)
	}
	if local != configPath {
		must(t, os.Remove(local))
	}
	must(t, os.Remove(alt))
	t.Setenv("BEACON_CONFIG", "")
	if code, text := f.run(args, checkOrigin, "yes\n"); code != 0 || f.posts != 1 || f.reads != 5 {
		t.Fatal("legacy pairing without initial settings failed:", text)
	}
	settings, _, err := actionexec.LegacySignalSnapshot(dir)
	must(t, err)
	if settings == nil || settings.Actor != checkApp || settings.Person != checkPerson || settings.Origin != checkOrigin {
		t.Fatal("legacy pairing did not publish the new app binding")
	}
	key, err := keychain.ReadBound(dir, collector)
	requirePairingKey(t, key, err, checkRelayKey)
	key, err = keychain.ReadBound(dir, vault.SignalRecordBinding(checkOrigin, checkApp))
	requirePairingKey(t, key, err, f.keys[0])
	key, err = keychain.ReadSignalAssistant(t.Context(), dir, checkOrigin, checkPerson, pairingActor)
	requirePairingKey(t, key, err, f.keys[2])
}

func TestSignalPairingKeepsV1StarterCollector(t *testing.T) {
	dir, _ := signalApplyFixture(t)
	if code, _, text := runSignalApply(t.Context(), t, signalVerificationFixture(t), applyArgs(dir, "@fixture"), applyInput(t), nil); code != 0 {
		t.Fatal("could not prepare the v1 starter:", text)
	}
	p, err := localstate.LoadSignalPreparation(dir)
	must(t, err)
	seedSignalAction(t, dir, true) // a committed starter can already have real journal history
	before := fixtureTree(t, dir)
	f := signalPairingFixture(t, true, true)
	if code, text := f.run([]string{"setup", "--pair", "--state-dir", dir}, checkOrigin, "yes\n"); code != 0 || f.posts != 1 || f.reads != 5 {
		t.Fatal("v2 code did not pair the other two roles on a v1 starter:", text)
	}
	pair := p.Pair()
	key, err := keychain.ReadPreparedSignal(dir, pair, vault.SignalCollectorBinding(checkOrigin, pair.CollectorAccount))
	requirePairingKey(t, key, err, checkRelayKey)
	key, err = keychain.ReadPreparedSignal(dir, pair, vault.SignalRecordBinding(checkOrigin, checkApp))
	requirePairingKey(t, key, err, f.keys[0])
	key, err = keychain.ReadSignalAssistant(t.Context(), dir, checkOrigin, checkPerson, pairingActor)
	requirePairingKey(t, key, err, f.keys[2])
	after := fixtureTree(t, dir)
	delete(before, filepath.Join(dir, signalDB))
	delete(after, filepath.Join(dir, signalDB))
	delete(after, filepath.Join(dir, "signal-peer.json"))
	if !reflect.DeepEqual(before, after) {
		t.Fatal("v2 pairing changed v1 starter files")
	}
}

func TestSignalPairingLiteralLoopbackAndEgress(t *testing.T) {
	dir, _ := signalApplyFixture(t)
	f := signalPairingFixture(t, false, false)
	server := egresstest.NewSignalServer(t, f.signalBearers(), http.HandlerFunc(f.serveHTTP), "pairing")
	defer server.Close()
	f.origin = server.URL
	if code, text := f.run([]string{"setup", "--pair", "--state-dir", dir, "--signal-origin", server.URL}, server.URL, "yes\n"); code != 0 {
		t.Fatal("literal loopback was not accepted:", text)
	}
	a, out, _ := previewCLI()
	for _, args := range [][]string{{"egress", "--signal-origin", server.URL}, {"egress", "--state-dir", dir}} {
		out.Reset()
		if a.main(t.Context(), args) != 0 || !strings.Contains(out.String(), "POST /api/beacon/pair") {
			t.Fatal("pairing POST was not declared in egress")
		}
	}
}

func TestSignalPairingNeverAcceptsTheCodeAsAnArgument(t *testing.T) {
	dir, _ := signalApplyFixture(t)
	f := signalPairingFixture(t, false, false)
	a, out, stderr := previewCLI()
	a.stdin = strings.NewReader("")
	for _, arg := range []string{f.code(checkOrigin), "--" + f.code(checkOrigin)} {
		if a.main(t.Context(), []string{"setup", "--state-dir", dir, arg}) == 0 || out.Len() != 0 || strings.Contains(stderr.String(), arg) {
			t.Fatal("a pairing code in an argument was accepted or reflected")
		}
	}
}
