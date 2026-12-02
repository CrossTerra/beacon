package main

import (
	"context"
	"encoding/json"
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
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/signal/signaltest"
	"github.com/CrossTerra/beacon/internal/source"
	"github.com/CrossTerra/beacon/internal/vault"
)

const pairedPAT = "github_pat_fixture"

func pairedPilot(t *testing.T, identities ...string) (string, *pairingFixture, *signaltest.Server) {
	t.Helper()
	dir, _ := signalApplyFixture(t)
	f := signalPairingFixture(t, false, false)
	f.person["identities"] = identities
	f.grant["identity_prefixes"] = identities
	f.issued["collector"].(approval.Object)["key"].(approval.Object)["identity_prefixes"] = identities
	if code, msg := f.run([]string{"setup", "--pair", "--state-dir", dir}, checkOrigin, "yes\nyes\n"); code != 0 {
		t.Fatal(msg)
	}
	signal := signaltest.New(f.keys[1])
	t.Cleanup(signal.Close)
	return dir, f, signal
}

func TestPairedGitHubCollector(t *testing.T) {
	dir, pair, signal := pairedPilot(t, "github:user:fixture", checkIdentity)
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
			io.WriteString(w, `{"login":"fixture"}`)
		case "/search/issues":
			io.WriteString(w, `{"total_count":1,"items":[{"number":8,"updated_at":"2026-11-08T12:02:00Z","repository_url":"https://api.github.com/repos/acme/app","pull_request":{"url":"https://api.github.com/repos/acme/app/pulls/8"},"user":{"login":"dana"}}]}`)
		case "/repos/acme/app/pulls/8":
			io.WriteString(w, `{"number":8,"state":"open","user":{"login":"dana"},"html_url":"https://github.com/acme/app/pull/8","title":"Fixture PR","created_at":"2026-11-01T00:00:00Z","requested_reviewers":[{"login":"fixture"}]}`)
		case "/repos/acme/app/issues/8/timeline":
			io.WriteString(w, `[{"id":21,"event":"review_requested","created_at":"2026-11-02T02:00:00Z","review_requester":{"login":"dana"},"requested_reviewer":{"login":"fixture"}}`)
			if pass.Load() > 0 {
				io.WriteString(w, `,{"id":22,"event":"review_request_removed","created_at":"2026-11-08T12:01:00Z","actor":{"login":"dana"},"requested_reviewer":{"login":"someone-else"}}`)
			}
			if pass.Load() > 1 {
				io.WriteString(w, `,{"id":23,"event":"review_request_removed","created_at":"2026-11-08T12:02:00Z","actor":{"login":"dana"},"requested_reviewer":{"login":"fixture"}}`)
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
	a.stdin = strings.NewReader(pairedPAT + "\ny\ny\n")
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
	removed := func() []map[string]json.RawMessage {
		var result []map[string]json.RawMessage
		for _, event := range signal.Events() {
			var fields map[string]json.RawMessage
			must(t, json.Unmarshal(event.Body, &fields))
			if string(fields["type"]) == `"github.review_request_removed"` {
				result = append(result, fields)
			}
		}
		return result
	}
	for i := int32(1); i <= 2; i++ {
		pass.Store(i)
		if a.main(t.Context(), []string{"run", "--once", "--summary"}) != 0 {
			t.Fatalf("withdrawal pass: %s", out)
		}
		got := removed()
		if i == 1 && len(got) != 0 || i == 2 && (len(got) != 1 || string(got[0]["closes"]) != `[{"key":"github:acme/app#8:timeline:21"}]`) {
			t.Fatalf("wrong withdrawals on pass %d: %+v (%s)", i, got, out)
		}
	}
	cfg.Mode = config.DryRun
	must(t, localstate.WritePairedCollector(filepath.Dir(filepath.Dir(cfg.Path)), *prep, cfg))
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
	dir, _, _ := pairedPilot(t, checkIdentity)
	short := filepath.Join(previewTemp(t), "state")
	must(t, os.Rename(dir, short)) // keep the Unix socket path within macOS's limit
	dir = short
	path := localstate.PairedCollectorPath(dir)
	must(t, os.Mkdir(filepath.Dir(path), 0o700))
	must(t, os.WriteFile(path, []byte("not a sealed config"), 0o600))
	a, _, stderr := previewCLI()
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
			t.Fatalf("approval service exited during startup: %d: %s", code, stderr)
		default:
		}
		probe, stop := context.WithTimeout(ctx, 200*time.Millisecond)
		defer stop()
		b, err := actsocket.Call(probe, dir, approval.Object{"op": "types"}, 0)
		return err == nil && strings.Contains(string(b), `"types"`)
	})
	cancel()
	select {
	case code := <-done:
		if code != 0 || !strings.Contains(stderr.String(), "Beacon skipped the paired collector") {
			t.Fatalf("approval startup did not skip the damaged collector: exit %d, %s", code, stderr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("approval service did not stop")
	}
}

func TestPairedGitHubRefusalWritesNothing(t *testing.T) {
	for _, scope := range []string{"", "repo"} {
		t.Run("scope="+scope, func(t *testing.T) {
			dir, pair, signal := pairedPilot(t, checkIdentity)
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
	return func(_ []string) http.RoundTripper {
		return grantTransport(func(r *http.Request) (*http.Response, error) {
			var target string
			switch r.URL.Host {
			case "signal.fixture.test":
				if r.URL.Path == "/api/me" || r.URL.RequestURI() == checkGrantPath {
					w := httptest.NewRecorder()
					pair.serveHTTP(w, r)
					return w.Result(), nil
				}
				target = signal
			case "api.github.com":
				target = github
			default:
				if strings.HasPrefix(r.URL.Host, "127.0.0.1:") {
					return http.DefaultTransport.RoundTrip(r)
				}
				t.Errorf("unexpected fixture host %s", r.URL.Host)
				return nil, io.ErrUnexpectedEOF
			}
			u, err := url.Parse(target)
			if err != nil {
				return nil, err
			}
			c := r.Clone(r.Context())
			c.URL.Scheme, c.URL.Host, c.Host = u.Scheme, u.Host, u.Host
			return http.DefaultTransport.RoundTrip(c)
		})
	}
}
