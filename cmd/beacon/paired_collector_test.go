package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/cursor"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/signal/signaltest"
	"github.com/CrossTerra/beacon/internal/source"
	"github.com/CrossTerra/beacon/internal/vault"
)

const pairedPAT = "github_pat_fixture"
const fixturePlaybookQueue = "/api/queue?limit=1&text=false&person=" + checkPerson

func pairedPilot(t *testing.T, identities ...string) (string, *pairingFixture, *signaltest.Server) {
	return pairedPilotWithLease(t, false, identities...)
}

func pairedPilotWithLease(t *testing.T, known bool, identities ...string) (string, *pairingFixture, *signaltest.Server) {
	t.Helper()
	dir, _ := signalApplyFixture(t)
	f := signalPairingFixture(t, false, false)
	if !known {
		// Exercise legacy claim events with a server predating discovery.
		f.capabilityReply = ""
	}
	f.person["identities"] = identities
	f.grant["identity_prefixes"] = identities
	f.issued["collector"].(approval.Object)["key"].(approval.Object)["identity_prefixes"] = identities
	if code, msg := f.run([]string{"setup", "--pair", "--state-dir", dir}, checkOrigin, "yes\nyes\n"); code != 0 {
		t.Fatal(msg)
	}
	signal := signaltest.New(t, f.keys[1])
	signal.Leases = known
	t.Cleanup(signal.Close)
	return dir, f, signal
}

// The service reads capabilities and polls for questions and playbook drafts. Give supervised fixtures a loopback
// Signal origin so those reads cannot leave the machine.
func pairedServicePilot(t *testing.T) (string, string) {
	t.Helper()
	dir, _ := signalApplyFixture(t)
	f := signalPairingFixture(t, false, false)
	server := egresstest.NewSignalServer(t, f.signalBearers(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.RequestURI()
		if r.Method == http.MethodGet && path == approval.SignalCapabilitiesPath && r.Header.Get("Authorization") == "Bearer "+f.keys[0] {
			// Distinguish the service probe from the setup probe in the record.
			fmt.Fprint(w, strings.Replace(f.capabilityReply, `"commit":null`, `"commit":"0123456789abcde"`, 1))
			return
		}
		if path == approval.SignalCapabilitiesPath && r.Header.Get("Authorization") != "Bearer "+f.bearer && r.Header.Get("Authorization") != "Bearer "+f.keys[0] {
			t.Error("capability read did not use the fixture pairing or approval-app key")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && (path == "/api/questions" || path == fixturePlaybookQueue) && r.ContentLength == 0 {
			if r.Header.Get("Authorization") != "Bearer "+f.keys[0] {
				t.Error("inbox poll did not use the fixture approval-app key")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if path == fixturePlaybookQueue {
				fmt.Fprintf(w, `{"person":{"id":%q},"playbook_asks":[],"playbook_fyis":[],"playbook_drafts":[]}`, checkPerson)
			} else {
				fmt.Fprintf(w, `{"person":{"id":%q},"questions":[]}`, checkPerson)
			}
			return
		}
		f.serveHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	f.origin = server.URL
	if code, msg := f.run([]string{"setup", "--pair", "--state-dir", dir, "--signal-origin", server.URL}, server.URL, "yes\n"); code != 0 {
		t.Fatal(msg)
	}
	return dir, server.URL
}

func TestPairedGitHubCollector(t *testing.T) {
	for _, tc := range []struct {
		name, tokenLogin, grantedIdentity string
		known                             bool
	}{
		{"mixed-case login with advertised lease", "Fixture", "github:user:fixture", true},
		{"mixed-case grant with legacy lease", "fixture", "github:user:Fixture", false},
	} {
		t.Run(tc.name, func(t *testing.T) { testPairedGitHubCollector(t, tc.tokenLogin, tc.grantedIdentity, tc.known) })
	}
}

func testPairedGitHubCollector(t *testing.T, tokenLogin, grantedIdentity string, known bool) {
	t.Helper()
	dir, pair, signal := pairedPilotWithLease(t, known, grantedIdentity, checkIdentity)
	signal.LeaseNow = func() time.Time { return signalSetupTime }
	var pass atomic.Int32
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+pairedPAT || r.Method != http.MethodGet {
			t.Error("unexpected GitHub request")
			http.NotFound(w, r)
			return
		}
		date := time.Date(2026, 11, 8, 12, int(pass.Load()), 0, 0, time.UTC)
		w.Header().Set("Date", date.Format(http.TimeFormat))
		switch r.URL.Path {
		case "/user":
			fmt.Fprintf(w, `{"login":%q}`, tokenLogin)
		case "/search/issues":
			io.WriteString(w, `{"total_count":1,"items":[{"number":8,"updated_at":"2026-11-08T12:02:00Z","repository_url":"https://api.github.com/repos/acme/app","pull_request":{"url":"https://api.github.com/repos/acme/app/pulls/8"},"user":{"login":"dana"}}]}`)
		case "/repos/acme/app/pulls/8":
			io.WriteString(w, `{"number":8,"state":"open","mergeable":true,"base":{"repo":{"id":1,"full_name":"acme/app"}},"user":{"login":"dana"},"html_url":"https://github.com/acme/app/pull/8","title":"Fixture PR","created_at":"2026-11-01T00:00:00Z","requested_reviewers":[{"login":"FIXTURE"}]}`)
		case "/repos/acme/app/issues/8/timeline":
			io.WriteString(w, `[{"id":21,"event":"review_requested","created_at":"2026-11-02T02:00:00Z","review_requester":{"login":"dana"},"requested_reviewer":{"login":"fIxTuRe"}}`)
			if pass.Load() > 0 {
				io.WriteString(w, `,{"id":22,"event":"review_request_removed","created_at":"2026-11-08T12:01:00Z","actor":{"login":"dana"},"requested_reviewer":{"login":"someone-else"}}`)
			}
			if pass.Load() > 1 {
				io.WriteString(w, `,{"id":23,"event":"review_request_removed","created_at":"2026-11-08T12:02:00Z","actor":{"login":"dana"},"requested_reviewer":{"login":"FIXTURE"}}`)
				io.WriteString(w, `,{"id":24,"event":"commented","created_at":"2026-11-08T12:02:01Z","user":{"login":"dana"},"body":"@FIXTURE please reply"}`)
			}
			if pass.Load() > 2 {
				io.WriteString(w, `,{"id":25,"event":"commented","created_at":"2026-11-08T12:03:00Z","user":{"login":"fIxTuRe"},"body":"Done"}`)
			}
			io.WriteString(w, `]`)
		case "/user/teams", "/repos/acme/app/pulls/8/reviews", "/repos/acme/app/pulls/8/comments":
			io.WriteString(w, `[]`)
		default:
			t.Errorf("unexpected GitHub path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(gh.Close)
	a, _, _ := previewCLI()
	var transcript strings.Builder
	a.stdout, a.stderr = &transcript, &transcript
	out, stderr := &transcript, &transcript
	a.transport = pilotTransport(t, pair, signal.URL, gh.URL)
	a.now = func() time.Time { return signalSetupTime }
	a.euid = func() int { return 501 }
	starter := filepath.Dir(localstate.SignalCollectorPath(dir))
	original := fixtureTree(t, starter)
	job, err := collectorJob(dir, "")
	must(t, err)
	if job != nil {
		t.Fatal("unsourced pair started a collector")
	}
	var elapsed time.Duration
	managedDir, err := localstate.Dir(dir, false)
	must(t, err)
	manager := &fakePairManager{t: t, dir: managedDir, now: &elapsed}
	a.pairServiceManager, a.pairTerminal = manager, func() bool { return true }
	a.now = func() time.Time { return signalSetupTime.Add(elapsed) }
	a.sleep = func(_ context.Context, d time.Duration) error { elapsed += d; return nil }
	a.stdin = strings.NewReader(pairedPAT + "\n\ny\ny\n")
	if code := a.main(t.Context(), []string{"source", "add", "github", "--new-read-token", "--repo", "acme/app"}); code != 0 {
		t.Fatalf("source add: %s\n%s", stderr, out)
	}
	t.Logf("GitHub transcript:\n%s", &transcript)
	if !reflect.DeepEqual(manager.log, []string{"reserve", "stop", "start", "socket", "socket", "release"}) ||
		!strings.Contains(transcript.String(), "Accepted github.\n"+collectorRestartQuestion+" [y/N]") {
		t.Fatal("accepted enrollment did not confirm and restart the installed service")
	}
	if !strings.Contains(out.String(), `"starter-github-review on acme/app": 1`) || !strings.Contains(stderr.String(), "Send these to Signal? [y/N]") ||
		!reflect.DeepEqual(fixtureTree(t, starter), original) || len(signal.Events()) != 0 || strings.Contains(out.String()+stderr.String(), pairedPAT) {
		t.Fatal("wrong preview or changed starter")
	}
	cfg, err := a.loadConfig("")
	must(t, err)
	if cfg.Seal.Owner.Empty() || !strings.Contains(transcript.String(), "Extra private sender domains") {
		t.Fatal("first paired GitHub enrollment did not set the default private list")
	}
	if cfg.Person.Identities["github"] != grantedIdentity {
		t.Fatalf("config did not preserve grant spelling: %q", cfg.Person.Identities["github"])
	}
	prep, err := localstate.LoadSignalPreparation(dir)
	must(t, err)
	bind := prep.Pair()
	must(t, vault.CheckSignalPairActivation(t.Context(), dir, bind))
	appKey, err := keychain.ReadPreparedSignal(dir, bind, vault.SignalRecordBinding(bind.Origin, bind.ApprovalActor))
	requirePairingKey(t, appKey, err, pair.keys[0])
	relayKey, err := keychain.ReadPreparedSignal(dir, bind, vault.SignalCollectorBinding(bind.Origin, bind.CollectorAccount))
	requirePairingKey(t, relayKey, err, pair.keys[1])
	assistantKey, err := keychain.ReadSignalAssistant(t.Context(), dir, bind.Origin, bind.Person, bind.AssistantActor)
	requirePairingKey(t, assistantKey, err, pair.keys[2])
	beforeReview := fixtureTree(t, dir)
	out.Reset()
	a.stdin = strings.NewReader("n\n")
	if code := a.main(t.Context(), []string{"source", "review", "github"}); code != 0 || !strings.Contains(out.String(), "Not confirmed. Nothing changed.") || !reflect.DeepEqual(beforeReview, fixtureTree(t, dir)) {
		t.Fatalf("declined review changed collector: %s", out)
	}
	st, err := cursor.Read(cfg.StatePath())
	must(t, err)
	if !st.Accepted("github") || cfg.Mode != config.Send {
		t.Fatal("source not activated")
	}
	out.Reset()
	if code := a.main(t.Context(), []string{"rules", "check"}); code != 0 || !strings.Contains(out.String(), "5 rules, 0 warnings, no errors") {
		t.Fatalf("rules check: %s\n%s", stderr, out)
	}
	job, err = collectorJob(dir, "")
	must(t, err)
	if job == nil || !strings.Contains(strings.Join(job.Command.Args, " "), cfg.Path) {
		t.Fatal("send-mode collector not selected")
	}
	if code := a.main(t.Context(), []string{"run", "--once", "--summary"}); code != 0 {
		t.Fatalf("send pass: %s\n%s", stderr, out)
	}
	if got := signal.LeaseClaims(); (got != 0) != known {
		t.Fatalf("wrong lease path: %d API claims (known=%v)", got, known)
	}
	found := false
	for _, event := range signal.Events() {
		var fields map[string]json.RawMessage
		must(t, json.Unmarshal(event.Body, &fields))
		if string(fields["type"]) == `"github.review_requested"` {
			found = true
			if string(fields["to"]) != `["@fixture"]` || fields["by"] != nil {
				t.Fatal("ask is not addressed to the paired person, or impersonates them")
			}
		}
	}
	if !found {
		t.Fatal("no review ask posted")
	}
	resolved := func() []map[string]json.RawMessage {
		var result []map[string]json.RawMessage
		for _, event := range signal.Events() {
			var fields map[string]json.RawMessage
			must(t, json.Unmarshal(event.Body, &fields))
			if string(fields["type"]) == `"github.resolved"` {
				result = append(result, fields)
			} else if string(fields["type"]) == `"github.review_request_removed"` && fields["closes"] != nil {
				t.Fatal("withdrawal observation, rather than the resolution, closed an ask")
			}
		}
		return result
	}
	for i := int32(1); i <= 3; i++ {
		pass.Store(i)
		if a.main(t.Context(), []string{"run", "--once", "--summary"}) != 0 {
			t.Fatalf("withdrawal pass: %s", out)
		}
		got := resolved()
		if i == 1 && len(got) != 0 || i >= 2 && (len(got) != 1 || string(got[0]["closes"]) != `[{"key":"github:acme/app#8:timeline:21"}]` || len(got[0]) != 6) {
			t.Fatalf("wrong resolution events on pass %d: %+v (%s)", i, got, out)
		}
	}
	var mention, own bool
	for _, event := range signal.Events() {
		var fields map[string]json.RawMessage
		must(t, json.Unmarshal(event.Body, &fields))
		switch string(fields["key"]) {
		case `"github:acme/app#8:comment:24"`:
			mention = string(fields["to"]) == `["@fixture"]` && fields["by"] == nil
		case `"github:acme/app#8:comment:25"`:
			var by struct{ Identity string }
			must(t, json.Unmarshal(fields["by"], &by))
			own = by.Identity == grantedIdentity
		}
	}
	if !mention || !own {
		t.Fatalf("mixed-case activity: addressed mention = %t; own event used exact grant = %t", mention, own)
	}
	cfg.Mode = config.DryRun
	body, err := localstate.ReadPairedCollectorRules(managedDir)
	must(t, err)
	lock, err := localstate.LockCollectorSetup(managedDir)
	must(t, err)
	writeErr := localstate.WritePairedCollector(managedDir, *prep, cfg, body)
	must(t, lock.Close())
	must(t, writeErr)
	job, err = collectorJob(dir, "")
	must(t, err)
	if job != nil {
		t.Fatal("dry-run config started a collector")
	}
	f, err := os.OpenFile(cfg.Path, os.O_APPEND|os.O_WRONLY, 0o600)
	must(t, err)
	_, err = f.WriteString("# changed by hand\n")
	must(t, err)
	must(t, f.Close())
	if _, err := a.loadConfig(cfg.Path); err == nil {
		t.Fatal("manually edited config was accepted")
	}
}

func TestDamagedPairedCollectorKeepsApprovalsUp(t *testing.T) {
	dir, origin := pairedServicePilot(t)
	short := filepath.Join(previewTemp(t), "state")
	must(t, os.Rename(dir, short)) // keep the Unix socket path within macOS's limit
	dir = short
	path := localstate.PairedCollectorPath(dir)
	must(t, os.Mkdir(filepath.Dir(path), 0o700))
	must(t, os.WriteFile(path, []byte("not a sealed config"), 0o600))
	a, _, _ := previewCLI()
	diagnostics, err := os.CreateTemp(dir, "diagnostics-*")
	must(t, err)
	defer diagnostics.Close()
	a.stderr = diagnostics
	diagnosticText := func() string { return fileText(dir, filepath.Base(diagnostics.Name())) }
	a.euid = func() int { return 501 }
	a.now = func() time.Time { return signalSetupTime }
	a.approvalListeners = func() ([]net.Listener, error) {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		return []net.Listener{l}, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- a.main(ctx, []string{"serve", "--state-dir", dir}) }()
	untilFixture(t, "approval socket after skipping damaged collector", func() bool {
		select {
		case code := <-done:
			t.Fatalf("approval service exited during startup: %d: %s", code, diagnosticText())
		default:
		}
		probe, stop := context.WithTimeout(ctx, 200*time.Millisecond)
		defer stop()
		b, err := actsocket.Call(probe, dir, approval.Object{"op": "types"}, 0)
		return err == nil && strings.Contains(string(b), `"types"`) && strings.Contains(diagnosticText(), "Beacon skipped the paired collector")
	})
	peer, err := approval.LoadSignalPeer(dir, origin, checkPerson)
	must(t, err)
	if peer == nil || peer.Signal == nil || peer.Signal.Commit != "0123456789abcde" || len(peer.Previous) != 1 || peer.Previous[0].Signal == nil || peer.Previous[0].Signal.Commit != "" {
		t.Fatalf("service did not record a new check with its own key: %+v", peer)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("approval service did not shut down cleanly: exit %d, %s", code, diagnosticText())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("approval service did not stop")
	}
}

func TestPairedGitHubRefusalWritesNothing(t *testing.T) {
	for _, scope := range []string{"", "repo"} {
		t.Run("scope="+scope, func(t *testing.T) {
			dir, pair, signal := pairedPilot(t, checkIdentity, "github:user:another-user")
			before := fixtureTree(t, dir)
			gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/user" {
					t.Error("provider collection began before verifying the grant")
				}
				w.Header().Set("X-OAuth-Scopes", scope)
				io.WriteString(w, `{"login":"fixture"}`)
			}))
			defer gh.Close()
			a, out, stderr := previewCLI()
			a.euid = func() int { return 501 }
			a.stdin = strings.NewReader(pairedPAT + "\ny\n")
			a.transport = pilotTransport(t, pair, signal.URL, gh.URL)
			code := a.main(t.Context(), []string{"source", "add", "github", "--repo", "acme/app", "--new-read-token"})
			want := "ask a Signal admin to attach the identity, then pair again"
			if scope == "repo" {
				want = "the GitHub grant is not read-only"
			}
			if code == 0 || !strings.Contains(stderr.String(), want) || strings.Contains(out.String()+stderr.String(), "Send these") || !reflect.DeepEqual(before, fixtureTree(t, dir)) {
				t.Fatalf("unexpected refusal: %s\n%s", stderr, out)
			}
		})
	}
}

func TestPairedGitHubStarterNearMiss(t *testing.T) {
	file, err := rules.Parse([]byte(pairedGitHubRules))
	must(t, err)
	if d := file.Decide(source.Item{Source: "github", Type: "review_requested"}); d.Tier != rules.Never {
		t.Fatal("unaddressed review request matched")
	}
}

func TestCollectorJobUnpaired(t *testing.T) {
	dir, cfg := t.TempDir(), filepath.Join(t.TempDir(), "config.yaml")
	must(t, os.WriteFile(cfg, nil, 0o600))
	job, err := collectorJob(dir, cfg)
	must(t, err)
	if job == nil || !strings.Contains(strings.Join(job.Command.Args, " "), cfg) {
		t.Fatal("ordinary collector config not selected")
	}
}

func pilotTransport(t *testing.T, pair *pairingFixture, signal, github string) func([]string) http.RoundTripper {
	relay := func(r *http.Request, target string) (*http.Response, error) {
		u, err := url.Parse(target)
		if err != nil {
			return nil, err
		}
		c := r.Clone(r.Context())
		c.URL.Scheme, c.URL.Host, c.Host = u.Scheme, u.Host, u.Host
		return http.DefaultTransport.RoundTrip(c)
	}
	checkedSignal := egresstest.SignalTransport(t, pair.signalBearers(), grantTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/me" || r.URL.RequestURI() == checkGrantPath {
			w := httptest.NewRecorder()
			pair.serveHTTP(w, r)
			return w.Result(), nil
		}
		return relay(r, signal)
	}))
	return func(_ []string) http.RoundTripper {
		return grantTransport(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Host {
			case "signal.fixture.test":
				return checkedSignal.RoundTrip(r)
			case "api.github.com":
				return relay(r, github)
			default:
				if strings.HasPrefix(r.URL.Host, "127.0.0.1:") {
					return http.DefaultTransport.RoundTrip(r)
				}
				t.Errorf("unexpected fixture host %s", r.URL.Host)
				return nil, io.ErrUnexpectedEOF
			}
		})
	}
}
