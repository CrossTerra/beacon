package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/approvalserve"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/coverage"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	personalstate "github.com/CrossTerra/beacon/internal/personal"
	"github.com/CrossTerra/beacon/internal/vault"
	"golang.org/x/sys/unix"
)

type doctorFixture struct {
	t              *testing.T
	a              *app
	home, dir, bin string
	journal        string
	prep           localstate.SignalPreparation
	stdout, stderr bytes.Buffer
}

var doctorCredentialFiles = []string{
	"unattended.kdbx", "unattended.keyx", "unattended.secret-service",
	"write-vault.json", "write-github.sealed", "write-slack.sealed", "write-google.sealed",
}

func newDoctorFixture(t *testing.T) *doctorFixture {
	t.Helper()
	base := os.TempDir()
	if runtime.GOOS == "darwin" {
		// Canonicalize as localstate.Dir does and leave room for the Unix socket name.
		resolved, err := filepath.EvalSymlinks(base)
		if err != nil || len(filepath.Join(resolved, "beacon-doc-0000000000", "Library/Application Support/beacon/run/act.sock")) > 103 {
			base = "/private/tmp"
		}
	}
	home, err := os.MkdirTemp(base, "beacon-doc-") // short enough for the Unix socket path
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	f := &doctorFixture{t: t, home: home}
	t.Setenv("HOME", f.home)
	for _, key := range []string{"XDG_CONFIG_HOME", "XDG_STATE_HOME", "BEACON_CONFIG", "CODEX_HOME", "CLAUDE_CONFIG_DIR"} {
		t.Setenv(key, "")
	}
	f.dir, err = localstate.Dir("", true)
	must(t, err)
	f.bin = filepath.Join(f.home, ".local/bin/beacon")
	f.write(f.bin, "test binary", 0o700)
	tools := openCodeTestDir(t)
	f.write(filepath.Join(tools, "opencode"), openCodeFixture(actionexec.OpenCodeVersion), 0o700)
	t.Setenv("PATH", tools)
	f.write(filepath.Join(filepath.Dir(f.bin), installReceiptName), fmt.Sprintf("%x\n", sha256.Sum256([]byte("test binary"))), 0o600)
	origin, err := approval.ParseOrigin(approval.LocalOrigin, "")
	must(t, err)
	must(t, localstate.Save(f.dir, origin))
	f.a = &app{stdout: &f.stdout, stderr: &f.stderr, now: time.Now, setupServiceCommand: f.running,
		keychain:  func() (keychain.Store, error) { t.Fatal("doctor requested credentials"); return nil, nil },
		transport: func([]string) http.RoundTripper { t.Fatal("doctor requested HTTP transport"); return nil },
		tailscale: func(context.Context, ...string) ([]byte, error) {
			t.Fatal("localhost must not call Tailscale")
			return nil, nil
		},
	}
	j, err := approval.OpenJournal(f.dir, time.Now(), "")
	must(t, err)
	f.journal = j.ID()
	must(t, approval.EnrollPasskey(f.dir, 0, time.Now(), []byte("not a usable vault"), func([]byte) error {
		f.write(filepath.Join(f.dir, "passkeys.json"), "not a usable key", 0o600)
		return nil
	}, func() error { return nil }))
	must(t, j.Close())
	for _, path := range doctorCredentialFiles {
		// No peer is attached: a blocking open would hang until the test timeout.
		must(t, unix.Mkfifo(filepath.Join(f.dir, path), 0o600))
	}
	f.prep = localstate.SignalPreparation{
		Version: 2, Origin: "https://signal.example.com", Handle: "fixture", Person: checkPerson, ApprovalActor: checkApp,
		CollectorActor: checkRelay, AssistantActor: pairingActor, Journal: f.journal,
		LocalBase: strings.Repeat("0", 64), VaultBase: strings.Repeat("0", 64),
	}
	lock, err := approval.LockOffline(f.dir)
	must(t, err)
	must(t, localstate.PrepareSignal(lock, f.prep, nil, nil))
	must(t, lock.Close())
	return f
}

func (f *doctorFixture) write(path, data string, mode os.FileMode) {
	f.t.Helper()
	must(f.t, os.MkdirAll(filepath.Dir(path), 0o700))
	must(f.t, os.WriteFile(path, []byte(data), mode))
}

func (f *doctorFixture) running(_ context.Context, name string, args ...string) ([]byte, error) {
	f.t.Helper()
	switch name {
	case "/bin/launchctl":
		if strings.Join(args, " ") == fmt.Sprintf("print gui/%d/dev.beacon.serve", os.Getuid()) {
			return []byte("gui job = {\n\tstate = running\n}\n"), nil
		}
	case "/usr/bin/systemctl":
		if strings.Join(args, " ") == "--user show --all --property=Id,LoadState,ActiveState,SubState beacon.service" {
			return []byte("Id=beacon.service\nLoadState=loaded\nActiveState=active\nSubState=running\n"), nil
		}
	}
	f.t.Fatalf("unexpected service command: %s %q", name, args)
	return nil, nil
}

func (f *doctorFixture) socket(p *actsocket.PairedSignal) *approval.Journal {
	f.t.Helper()
	j, err := approval.OpenJournal(f.dir, time.Now(), "")
	must(f.t, err)
	o, err := localstate.Load(f.dir)
	must(f.t, err)
	s, err := actsocket.Listen(f.dir, j, actsocket.Options{Now: time.Now, Origin: o, PairedSignal: p})
	must(f.t, err)
	ctx, cancel := context.WithCancel(f.t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	f.t.Cleanup(func() {
		cancel()
		_ = s.Close()
		<-done
		must(f.t, j.Close())
	})
	return j
}

func (f *doctorFixture) manageCollector() string {
	f.t.Helper()
	c := f.prep.NewPairedCollector(f.dir)
	c.Mode = config.Send
	c.Seal.Owner.Senders = []string{"private-list.example.test"}
	c.Sources = []config.Source{{Kind: "fixture", Path: "unused"}, {Kind: "fixture", Name: "second", Path: "unused"}, {Kind: "fixture", Name: "third", Path: "unused"}}
	b, err := c.Marshal()
	must(f.t, err)
	f.write(c.Path, "# beacon-managed: fake seal, cannot be verified\n"+string(b), 0o600)
	return c.StatePath()
}

func (f *doctorFixture) tailnet() {
	f.t.Helper()
	o, err := approval.ParseOrigin(setupTestTailURL, setupTestTailLogin)
	must(f.t, err)
	must(f.t, localstate.Save(f.dir, o))
	f.a.tailscale = setupTestTailscale
}

func TestDoctorTailnetPairingAndServeAreIndependent(t *testing.T) {
	f := newDoctorFixture(t)
	f.tailnet()
	status := func() doctorReport { return f.a.inspectDoctor(t.Context(), runtime.GOOS, f.bin, false) }
	r := status()
	if r.exit != 2 || r.Signal.Status != "prepared" || len(r.Findings) != 2 || r.Findings[1].Code != "signal_pairing_unconfirmed" {
		t.Fatalf("doctor treated the unconfirmed tailnet pair as active or invalid: %+v", r)
	}
	f.socket(&actsocket.PairedSignal{Origin: f.prep.Origin, Handle: f.prep.Handle})
	r = status()
	if r.exit != 0 || r.ReviewOrigin != setupTestTailURL || r.Signal.Status != "paired" || r.Signal.Origin != f.prep.Origin || len(r.Findings) != 0 {
		t.Fatalf("doctor did not confirm the healthy tailnet review and Signal pairing: %+v", r)
	}
	f.a.tailscale = func(_ context.Context, args ...string) ([]byte, error) {
		if strings.Join(args, " ") != "serve status --json" {
			t.Fatalf("unexpected Tailscale command: %q", args)
		}
		return []byte(`{"AllowFunnel":{"box.tail.ts.net:443":true}}`), nil
	}
	r = status()
	if r.exit != 1 || r.Signal.Status != "paired" || len(r.Findings) != 1 || r.Findings[0].Code != "serve_check_failed" {
		t.Fatalf("doctor did not report the review-only problem: %+v", r)
	}
}

func TestDoctorAdministratorPairingOnTailnet(t *testing.T) {
	f := newDoctorFixture(t)
	f.tailnet()
	must(t, os.RemoveAll(filepath.Join(f.dir, localstate.SignalPreparationDir)))
	for _, name := range doctorCredentialFiles {
		must(t, os.Remove(filepath.Join(f.dir, name)))
	}
	seedCLIFixtureVault(t, f.dir)
	pair := signalPairingFixture(t, true, true)
	auth := pair.signalBearers()
	auth[checkAppKey] = "approval_app"
	signalServer := egresstest.NewSignalServer(t, auth, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet && req.URL.RequestURI() == approval.SignalCapabilitiesPath {
			http.NotFound(w, req)
			return
		}
		if req.Method == http.MethodGet && (req.URL.RequestURI() == "/api/questions" || req.URL.RequestURI() == fixturePlaybookQueue) {
			w.WriteHeader(http.StatusServiceUnavailable) // The diagnostic does not depend on Signal availability.
			return
		}
		pair.serveHTTP(w, req)
	}))
	defer signalServer.Close()
	pair.origin = signalServer.URL
	_, _ = seedLegacyPairingCollectorAt(t, f.dir, pair.origin)
	b, err := json.Marshal(actionexec.Settings{Signal: &actionexec.SignalSettings{
		Origin: pair.origin, Handle: "fixture", Actor: checkApp, Person: checkPerson,
	}})
	must(t, err)
	f.write(filepath.Join(f.dir, "action-providers.json"), string(b), 0o600)
	must(t, vault.Put(f.dir, vault.SignalRecordBinding(pair.origin, checkApp), checkAppKey))
	review, err := localstate.Load(f.dir)
	must(t, err)
	start := func() func() {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			done <- approvalserve.Run(ctx, approvalserve.Options{StateDir: f.dir, Origin: review, CheckOrigin: true,
				ListenReview: func() ([]net.Listener, error) { return nil, nil }})
		}()
		stop := sync.OnceFunc(func() { cancel(); must(t, <-done) })
		t.Cleanup(stop)
		wait, deadline := context.WithTimeout(t.Context(), 10*time.Second)
		defer deadline()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for !proposalSocketReady(wait, f.dir) {
			select {
			case <-tick.C:
			case <-wait.Done():
				t.Fatal("fixture approval socket did not become ready")
			}
		}
		return stop
	}
	inspect := func() doctorReport { return f.a.inspectDoctor(t.Context(), runtime.GOOS, f.bin, false) }
	stop := start()
	r := inspect()
	if r.exit != 1 || r.Signal.Status != "legacy_configured" || len(r.Findings) != 1 || r.Findings[0].Code != "signal_legacy_configured" ||
		!strings.Contains(r.Findings[0].Fix, "setup --pair") || r.Collector.Mode != "send" {
		t.Fatalf("unpaired administrator setup was not identified: %+v", r)
	}
	stop()
	if code, text := pair.run([]string{"setup", "--pair", "--state-dir", f.dir}, pair.origin, "yes\n"); code != 0 {
		t.Fatal("legacy tailnet pairing failed:", text)
	}
	stop = start()
	r = inspect()
	if r.exit != 0 || r.ReviewOrigin != setupTestTailURL || r.Signal != (doctorSignal{"paired", pair.origin, "@fixture"}) ||
		len(r.Findings) != 0 || r.Collector.Mode != "send" || r.Passkeys == nil || *r.Passkeys != 1 {
		t.Fatalf("doctor did not recognize the pair and keep the old collector layout: %+v", r)
	}
	stop()
	// An assistant without an unambiguous approval-app binding is not startup evidence.
	must(t, vault.Put(f.dir, vault.SignalRecordBinding(pair.origin, checkRelay), checkAppKey))
	stop = start()
	r = inspect()
	stop()
	if r.exit != 2 || r.Signal.Status != "unconfirmed" || len(r.Findings) != 1 || r.Findings[0].Code != "signal_pairing_unconfirmed" {
		t.Fatalf("conflicting app binding was reported as paired or never paired: %+v", r)
	}
}

func TestDoctorHealthyWithoutVaultOrAppConfigReads(t *testing.T) {
	f := newDoctorFixture(t)
	f.socket(&actsocket.PairedSignal{Origin: f.prep.Origin, Handle: f.prep.Handle})
	state := f.manageCollector()
	now := time.Now().UTC()
	var rec coverage.Record
	for _, name := range []string{"fixture", "second", "third"} {
		rec.Observe(name, time.Minute, coverage.Pass{}, now)
	}
	must(t, coverage.Write(state, rec))
	// The app configuration is deliberately unreadable and unparseable. Only
	// the stat snapshot and the receipt may be used by doctor.
	path := filepath.Join(f.home, ".codex/config.toml")
	f.write(path, "PRIVATE APP CONFIG FIXTURE", 0o000)
	info, err := os.Lstat(path)
	must(t, err)
	rememberMCPRegistration(f.bin, "codex", connectFile{path: path, info: info})
	// A configured managed collector and a paired socket must still produce a
	// clean report. The private-file reader would reject the FIFOs even with a
	// nonblocking open, so an accidental vault check must not become a finding.
	r := f.a.inspectDoctor(t.Context(), runtime.GOOS, f.bin, false)
	if r.exit != 0 || len(r.Findings) != 0 || r.Passkeys == nil || *r.Passkeys != 1 || r.Signal.Status != "paired" || r.Signal.Handle != "@fixture" ||
		r.ReceiptMatches == nil || !*r.ReceiptMatches || r.Collector.Mode != "send" || len(r.Collector.Coverage) != 3 || r.MCPApps[2].Registration != "recorded" {
		t.Fatalf("bad healthy report: %+v", r)
	}
	// Exercise the CLI schema. The test executable is not the installed copy.
	if got := f.a.main(t.Context(), []string{"doctor", "--json"}); got != 1 || f.stderr.Len() != 0 {
		t.Fatalf("exit=%d, stderr=%q", got, &f.stderr)
	}
	var wire map[string]json.RawMessage
	must(t, json.Unmarshal(f.stdout.Bytes(), &wire))
	for _, k := range strings.Fields("schema_version version commit receipt_matches service review_origin passkeys_enrolled signal record_delivery collector google_actions providers mcp_apps findings") {
		if _, ok := wire[k]; !ok {
			t.Fatalf("missing %s in %s", k, &f.stdout)
		}
	}
	if len(wire) != 14 || string(wire["record_delivery"]) != `{"blocked":false}` || string(wire["schema_version"]) != "1" || string(wire["google_actions"]) != `"not_configured"` || strings.Contains(f.stdout.String(), "PRIVATE") || strings.Contains(f.stdout.String(), "private-list.example.test") {
		t.Fatalf("unexpected JSON: %s", &f.stdout)
	}
	var providers actionexec.ProviderConfig
	must(t, json.Unmarshal(wire["providers"], &providers))
	if providers.Status != "absent" || providers.Adapters["github.workflow_dispatch"] != "disabled" {
		t.Fatalf("bad provider status: %s", wire["providers"])
	}
	var findings []map[string]string
	must(t, json.Unmarshal(wire["findings"], &findings))
	if len(findings) != 1 || len(findings[0]) != 3 || findings[0]["code"] != "not_installed_binary" || findings[0]["who"] != "assistant" || findings[0]["fix"] == "" {
		t.Fatalf("bad finding schema: %s", wire["findings"])
	}
	if strings.Contains(r.human(), "not_installed_binary") || !strings.Contains(r.human(), "No local problems found") {
		t.Fatal(r.human())
	}
	f.stdout.Reset()
	f.a.setupServiceCommand = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("PRIVATE") }
	if got := f.a.main(t.Context(), []string{"doctor", "--json"}); got != 2 || f.stderr.Len() != 0 || !strings.Contains(f.stdout.String(), `"code":"service_unknown"`) {
		t.Fatalf("unknown exit=%d stdout=%q stderr=%q", got, &f.stdout, &f.stderr)
	}
	for _, name := range doctorCredentialFiles {
		info, err := os.Lstat(filepath.Join(f.dir, name))
		must(t, err)
		if info.Mode() != os.ModeNamedPipe|0o600 {
			t.Fatalf("doctor changed the credential fixture %s", name)
		}
	}
}

func TestDoctorReportsPersonalRestrictionsFromCollectorState(t *testing.T) {
	f := newDoctorFixture(t)
	f.socket(&actsocket.PairedSignal{Origin: f.prep.Origin, Handle: f.prep.Handle})
	state := f.manageCollector()
	now := time.Now().UTC()
	var rec coverage.Record
	for _, name := range []string{"fixture", "second", "third"} {
		rec.Observe(name, time.Minute, coverage.Pass{}, now)
	}
	must(t, coverage.Write(state, rec))
	store := collectorRestrictions(f.prep.NewPairedCollector(f.dir))
	inspect := func() doctorReport { return f.a.inspectDoctor(t.Context(), runtime.GOOS, f.bin, false) }
	must(t, store.Observe(personalstate.NewRestrictions([]string{"gmail:*", "drive:*", "not-a-personal-stem:*"}),
		slices.Values([]string{"gmail:fixture:thread:one", "drive:fixture:one", "not-a-personal-stem:fixture:one"})))
	r := inspect()
	if r.exit != 0 || len(r.Notices) != 1 || !strings.Contains(r.Notices[0], "drive:*, gmail:*") {
		t.Fatalf("missing waiting stems on upgrade: %+v", r)
	}
	must(t, store.SetConfirmed("gmail:", true))
	r = inspect()
	if len(r.Notices) != 1 || strings.Contains(r.Notices[0], "gmail:*") || !strings.Contains(r.human(), "drive:*. Personal collector bodies stay local") || !strings.Contains(r.human(), "Needs you") {
		t.Fatalf("doctor did not subtract confirmed stems: %+v", r)
	}
	if code := f.a.main(t.Context(), []string{"doctor", "--json"}); code != 1 { // test executable is not the installed copy
		t.Fatalf("doctor exit=%d: %s", code, &f.stdout)
	}
	var wire doctorReport
	must(t, json.Unmarshal(f.stdout.Bytes(), &wire))
	if !slices.Equal(wire.Notices, r.Notices) {
		t.Fatal("doctor JSON and human report disagree on waiting stems")
	}
	must(t, store.SetConfirmed("drive:", true))
	if r := inspect(); r.exit != 0 || len(r.Notices) != 0 {
		t.Fatalf("notice persisted after confirmation: %+v", r)
	}
	for _, corrupt := range []string{`{"bad":`, `{}`, `{"origin":"https://signal.example.com","handle":"fixture"}`} {
		path := filepath.Join(state, "personal-confirmations.json")
		f.write(path, corrupt, 0o600)
		r = inspect()
		if r.exit != 2 || len(r.Findings) != 1 || r.Findings[0].Code != "personal_confirmations_unknown" || len(r.Notices) != 0 || !strings.Contains(r.human(), "could not read or validate personal-confirmations.json") {
			t.Fatalf("corrupt state not reported: %+v", r)
		}
		b, err := os.ReadFile(path)
		must(t, err)
		if string(b) != corrupt {
			t.Fatal("doctor modified corrupt confirmation state")
		}
	}
	// A declaration that no longer agrees with the pairing has no usable local binding.
	path := localstate.PairedCollectorPath(f.dir)
	b, err := os.ReadFile(path)
	must(t, err)
	f.write(path, strings.Replace(string(b), "@fixture", "@other", 1), 0o600)
	r = inspect()
	if r.exit != 2 || len(r.Findings) != 1 || r.Findings[0].Code != "binding_missing" || !strings.Contains(r.human(), "could not verify the local Signal binding") {
		t.Fatalf("missing local binding not reported: %+v", r)
	}
}

func TestDoctorMCPConfigRewritesAreInformational(t *testing.T) {
	f := newDoctorFixture(t)
	f.socket(&actsocket.PairedSignal{Origin: f.prep.Origin, Handle: f.prep.Handle})
	for _, tc := range []struct{ app, relativePath, want string }{
		{"claude", ".claude.json", "not_checked"},
		{"opencode", ".config/opencode/opencode.jsonc", "not_checked"},
		{"codex", ".codex/config.toml", "changed"},
		{connectClaudeDesktopTarget, "Library/Application Support/Claude/claude_desktop_config.json", "changed"},
	} {
		path := filepath.Join(f.home, tc.relativePath)
		f.write(path, "original", 0o600)
		info, err := os.Lstat(path)
		must(t, err)
		rememberMCPRegistration(f.bin, tc.app, connectFile{path: path, info: info})
		receipt := filepath.Join(mcpReceiptDir(f.bin), tc.app)
		if tc.want == "not_checked" {
			if _, err := os.Lstat(receipt); !os.IsNotExist(err) {
				t.Fatalf("%s should not get a receipt: %v", tc.app, err)
			}
			// An older doctor build could have left this receipt behind.
			f.write(receipt, mcpFingerprint(path, info), 0o600)
		}
		// Model an atomic rewrite of unrelated configuration by the app.
		f.write(path+".new", "rewritten config", 0o600)
		must(t, os.Rename(path+".new", path))
	}
	r := f.a.inspectDoctor(t.Context(), "darwin", f.bin, false)
	if r.exit != 0 || len(r.Findings) != 0 {
		t.Fatalf("app rewrites should not produce a finding or fail doctor: %+v", r)
	}
	for _, app := range r.MCPApps {
		want := "changed"
		if app.App == "claude" || app.App == "opencode" {
			want = "not_checked"
		}
		if app.Registration != want {
			t.Errorf("%s: got %q, want %q", app.App, app.Registration, want)
		}
	}
}

func TestDoctorMCPFindings(t *testing.T) {
	for _, tc := range []struct {
		name, code, who, remedy, desktop string
		edit                             func(*doctorFixture, string, string)
	}{
		{"receipt permissions", "mcp_receipt_unreadable", "person", "with mode 0600", "not_recorded", func(f *doctorFixture, dir, _ string) {
			must(f.t, os.Chmod(filepath.Join(dir, "codex"), 0o644))
		}},
		{"receipt directory", "mcp_receipt_directory_unreadable", "person", "with mode 0700", "unknown", func(f *doctorFixture, dir, _ string) {
			must(f.t, os.Chmod(dir, 0o755))
		}},
		{"invalid CODEX_HOME", "mcp_codex_home_invalid", "assistant", "Set CODEX_HOME to the actual Codex configuration directory as an absolute path", "not_recorded", func(f *doctorFixture, _, _ string) {
			f.t.Setenv("CODEX_HOME", "PRIVATE-relative-path")
		}},
		{"symlinked config", "mcp_config_path_unusable", "person", "Restore access to a regular config file", "not_recorded", func(f *doctorFixture, _, cfg string) {
			must(f.t, os.Rename(cfg, cfg+".backup"))
			must(f.t, os.Symlink(cfg+".backup", cfg))
		}},
		{"inaccessible config path", "mcp_config_path_unusable", "person", "Restore access to a regular config file", "not_recorded", func(f *doctorFixture, _, cfg string) {
			parent := filepath.Dir(cfg)
			must(f.t, os.Rename(parent, parent+".backup"))
			f.write(parent, "not a directory", 0o600)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDoctorFixture(t)
			f.socket(&actsocket.PairedSignal{Origin: f.prep.Origin, Handle: f.prep.Handle})
			cfg := filepath.Join(f.home, ".codex/config.toml")
			f.write(cfg, "PRIVATE app config", 0o600)
			info, err := os.Lstat(cfg)
			must(t, err)
			rememberMCPRegistration(f.bin, "codex", connectFile{path: cfg, info: info})
			tc.edit(f, mcpReceiptDir(f.bin), cfg)
			r := f.a.inspectDoctor(t.Context(), "darwin", f.bin, false)
			wantApps := []doctorApp{{"opencode", "not_checked"}, {"claude", "not_checked"}, {"codex", "unknown"}, {connectClaudeDesktopTarget, tc.desktop}}
			if r.exit != 2 || !slices.Equal(r.MCPApps, wantApps) || len(r.Findings) != 1 {
				t.Fatalf("unexpected MCP diagnostics: %+v", r)
			}
			finding := r.Findings[0]
			if finding.Code != tc.code || finding.Who != tc.who || !strings.Contains(finding.Fix, tc.remedy) ||
				strings.Contains(finding.Fix, "beacon connect") || strings.Contains(finding.Fix, "PRIVATE") {
				t.Fatalf("unexpected MCP finding: %+v", finding)
			}
		})
	}
}

func TestStatusUsageIncludesReview(t *testing.T) {
	var stderr bytes.Buffer
	a := &app{stdout: &bytes.Buffer{}, stderr: &stderr}
	if got := a.main(t.Context(), []string{"status", "unexpected"}); got == 0 || !strings.Contains(stderr.String(), "--review") {
		t.Fatalf("status exit=%d stderr=%q", got, &stderr)
	}
}

func TestDoctorFindings(t *testing.T) {
	for _, tc := range []struct {
		code  string
		exit  int
		edits func(*doctorFixture)
	}{
		{"home_unknown", 2, func(f *doctorFixture) { f.t.Setenv("HOME", "relative") }},
		{"install_receipt_missing", 1, func(f *doctorFixture) { must(f.t, os.Remove(filepath.Join(filepath.Dir(f.bin), installReceiptName))) }},
		{"install_receipt_unknown", 2, func(f *doctorFixture) {
			must(f.t, os.Remove(f.bin))
			must(f.t, os.Remove(filepath.Join(filepath.Dir(f.bin), installReceiptName)))
			must(f.t, os.Remove(filepath.Dir(f.bin)))
			f.write(filepath.Dir(f.bin), "not a directory", 0o600)
		}},
		{"install_receipt_mismatch", 1, func(f *doctorFixture) { f.write(f.bin, "not the installed build", 0o700) }},
		{"service_unknown", 2, func(f *doctorFixture) {
			f.a.setupServiceCommand = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("PRIVATE") }
		}},
		{"service_not_loaded", 1, func(f *doctorFixture) {
			f.a.setupServiceCommand = func(context.Context, string, ...string) ([]byte, error) {
				return []byte("Id=beacon.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n"), nil
			}
		}},
		{"service_not_running", 1, func(f *doctorFixture) {
			f.a.setupServiceCommand = func(context.Context, string, ...string) ([]byte, error) {
				return []byte("Id=beacon.service\nLoadState=loaded\nActiveState=failed\nSubState=failed\n"), nil
			}
		}},
		{"socket_unavailable", 2, func(*doctorFixture) {}},
		{"setup_missing", 1, func(f *doctorFixture) { must(f.t, os.Rename(f.dir, f.dir+".old")) }},
		{"state_unknown", 2, func(f *doctorFixture) { must(f.t, os.Chmod(f.dir, 0o755)) }},
		{"review_origin_unknown", 2, func(f *doctorFixture) {
			f.write(filepath.Join(f.dir, "settings.json"), `{ "origin": "PRIVATE" }`, 0o600)
		}},
		{"serve_check_failed", 1, func(f *doctorFixture) {
			f.tailnet()
			f.a.tailscale = func(_ context.Context, args ...string) ([]byte, error) {
				if strings.Join(args, " ") != "serve status --json" {
					f.t.Fatalf("unexpected Tailscale command: %q", args)
				}
				return []byte(`{}`), nil
			}
		}},
		{"serve_check_unknown", 2, func(f *doctorFixture) {
			f.tailnet()
			f.a.tailscale = func(context.Context, ...string) ([]byte, error) { return nil, errors.New("PRIVATE") }
		}},
		{"passkeys_unknown", 2, func(f *doctorFixture) { must(f.t, os.Remove(filepath.Join(f.dir, "passkeys.json"))) }},
		{"passkeys_not_enrolled", 1, func(f *doctorFixture) {
			j, err := approval.OpenJournal(f.dir, time.Now(), "")
			must(f.t, err)
			must(f.t, j.RecordLocal("passkeys_reset", time.Now()))
			must(f.t, j.Close())
			must(f.t, os.Remove(filepath.Join(f.dir, "passkeys.json")))
		}},
		{"signal_setup_unknown", 2, func(f *doctorFixture) {
			f.write(filepath.Join(f.dir, localstate.SignalPreparationDir, "connection.json"), "PRIVATE", 0o600)
		}},
		{"signal_not_configured", 1, func(f *doctorFixture) {
			must(f.t, os.Rename(filepath.Join(f.dir, localstate.SignalPreparationDir), filepath.Join(f.dir, "old")))
		}},
		{"signal_pairing_unconfirmed", 2, func(f *doctorFixture) {}},
		{"collector_config_unknown", 2, func(f *doctorFixture) { f.write(localstate.PairedCollectorPath(f.dir), "PRIVATE", 0o600) }},
		{"coverage_unknown", 2, func(f *doctorFixture) {
			f.write(filepath.Join(f.manageCollector(), coverage.FileName), "PRIVATE", 0o600)
		}},
		{"coverage_missing", 1, func(f *doctorFixture) { f.manageCollector() }},
		{"coverage_failing", 1, func(f *doctorFixture) {
			var rec coverage.Record
			for range 2 {
				rec.Observe("fixture", time.Minute, coverage.Pass{Failed: "source_unauthorized"}, time.Now())
			}
			must(f.t, coverage.Write(f.manageCollector(), rec))
		}},
		{"coverage_limited", 1, func(f *doctorFixture) {
			var rec coverage.Record
			rec.Observe("fixture", time.Minute, coverage.Pass{Limited: true}, time.Now())
			must(f.t, coverage.Write(f.manageCollector(), rec))
		}},
	} {
		t.Run(tc.code, func(t *testing.T) {
			f := newDoctorFixture(t)
			tc.edits(f)
			if tc.code != "socket_unavailable" && tc.code != "review_origin_unknown" && tc.code != "setup_missing" && tc.code != "state_unknown" {
				p := &actsocket.PairedSignal{Origin: f.prep.Origin, Handle: f.prep.Handle}
				if tc.code == "signal_pairing_unconfirmed" {
					p.Handle = "different"
				}
				f.socket(p)
			}
			r := f.a.inspectDoctor(t.Context(), "linux", f.bin, false)
			for _, finding := range r.Findings {
				if finding.Code == tc.code && r.exit == tc.exit && !strings.Contains(r.human(), "PRIVATE") {
					return
				}
			}
			t.Fatalf("wanted %s and exit %d, got exit %d and %+v", tc.code, tc.exit, r.exit, r.Findings)
		})
	}
}
