package actionexec

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
)

func TestMergeLabelBudgetAcrossRestartsWithCanceledReads(t *testing.T) {
	for _, phase := range []string{"vault", "http", "crash"} {
		t.Run(phase, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "journal")
			now := time.Unix(1_800_000_000, 0)
			var opens, reads int
			var cut context.CancelFunc
			var key keychain.Secret
			p := labelProviders(t, dir, func() time.Time { return now }, func(*http.Request) (*http.Response, error) {
				reads++
				cut()
				return nil, context.Canceled
			})
			p.github.read = func() (keychain.Secret, error) {
				opens++
				if phase == "vault" {
					cut() // cancellation while the vault is open
				}
				key = secret("fixture-read")
				return key, nil
			}
			for i := range 20 {
				j, err := approval.OpenJournal(dir, now, "")
				requireOK(t, err)
				w := p.NewMergeLabeler(j, j.OpenMergeLabels())
				if i == 0 {
					addLabelProposal(t, w, "CrossTerra/signal", 1)
				}
				if phase == "crash" {
					// Leave the exact state a hard stop before the final save would leave.
					save := w.save
					w.save = func(data *approval.MergeLabelSnapshot, at time.Time) bool {
						if !data.VaultOpens[len(data.VaultOpens)-1].After(at) {
							return false
						}
						return save(data, at)
					}
				}
				ctx, cancel := context.WithCancel(t.Context())
				cut = cancel
				w.batch(ctx)
				cancel()
				if !key.Same(secret(strings.Repeat("\x00", len("fixture-read")))) {
					t.Fatal("interrupted batch retained its token")
				}
				if len(j.MergeLabelCandidates(now)) != 1 {
					t.Fatal("fixture no longer has work due")
				}
				requireOK(t, j.Close())
				now = now.Add(time.Minute)
			}
			wantReads := approval.MergeLabelVaultsPerHour
			if phase == "vault" {
				wantReads = 0
			}
			if opens != approval.MergeLabelVaultsPerHour || reads != wantReads {
				t.Fatalf("after restarts: %d vaults, %d reads", opens, reads)
			}
			j, err := approval.OpenJournal(dir, now, "")
			requireOK(t, err)
			defer j.Close()
			data := j.OpenMergeLabels().Snapshot()
			if len(data.VaultOpens) != opens || len(data.GitHubReads) != wantReads {
				t.Fatal("attempts not durable across restarts")
			}
		})
	}
}

func TestMergeLabelReadBudgetAcrossRestarts(t *testing.T) {
	var reads int
	w, at := labelFixture(t, func(*http.Request) (*http.Response, error) {
		reads++
		return nil, errors.New("fixture failure")
	})
	for i := range 35 {
		addLabelProposal(t, w, "CrossTerra/signal", int64(i+1))
	}
	w.batch(t.Context())
	requireOK(t, w.journal.Close())
	*at = at.Add(time.Minute)
	j, err := approval.OpenJournal(w.h.dir, *at, "")
	requireOK(t, err)
	defer j.Close()
	w = (&Providers{github: w.h}).NewMergeLabeler(j, j.OpenMergeLabels())
	w.batch(t.Context())
	if reads != approval.MergeLabelReadsPerHour || len(w.data.VaultOpens) != 1 {
		t.Fatalf("restart spent more quota: %d reads, %d vaults", reads, len(w.data.VaultOpens))
	}
}

func TestMergeLabelStartupFindsPendingProposalsWithoutSidecar(t *testing.T) {
	const repo, title = "CrossTerra/signal", "Startup label"
	w, at := labelFixture(t, func(req *http.Request) (*http.Response, error) {
		if !strings.HasSuffix(req.URL.Path, "/pulls/1") {
			t.Errorf("startup read an unexpected proposal: %q", req.URL.Path)
		}
		return jsonReply(http.StatusOK, labelPull(1, repo, "main", fixtureHead, title, "octo-cat")), nil
	})
	pending := addLabelProposal(t, w, repo, 1)
	decided := addLabelProposal(t, w, repo, 2)
	requireOK(t, w.journal.Decline(decided.ID, "", *at))
	requireOK(t, w.journal.Close())
	*at = at.Add(time.Minute)
	j, err := approval.OpenJournal(w.h.dir, *at, "")
	requireOK(t, err)
	defer j.Close()
	if _, err := os.Stat(filepath.Join(w.h.dir, "merge-labels.json")); !os.IsNotExist(err) {
		t.Fatalf("expected a pre-upgrade journal without a sidecar: %v", err)
	}
	store := j.OpenMergeLabels()
	w = (&Providers{github: w.h}).NewMergeLabeler(j, store)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	w.save = func(data *approval.MergeLabelSnapshot, at time.Time) bool {
		ok := store.Save(data, at)
		if ok && data.Entries[pending.ID].Title == title {
			cancel()
		}
		return ok
	}
	w.Run(ctx) // no proposal callback or wake after startup
	if entries := store.Snapshot().Entries; len(entries) != 1 || entries[pending.ID].Title != title {
		t.Fatal("startup did not label only the pending pre-upgrade proposal")
	}
}

func TestMergeLabelCannotOpenVaultWithoutDurableCharge(t *testing.T) {
	for _, bad := range []string{"corrupt", "not writable"} {
		t.Run(bad, func(t *testing.T) {
			w, _ := labelFixture(t, func(*http.Request) (*http.Response, error) { return nil, errors.New("unexpected network") })
			w.h.read = func() (keychain.Secret, error) {
				t.Error("unmetered vault open")
				return keychain.Secret{}, errors.New("unexpected vault open")
			}
			addLabelProposal(t, w, "CrossTerra/signal", 1)
			path := filepath.Join(w.h.dir, "merge-labels.json")
			if bad == "corrupt" {
				requireOK(t, os.WriteFile(path, []byte(`{"entries":{},"vault_opens":"broken"}`), 0o600))
				w = (&Providers{github: w.h}).NewMergeLabeler(w.journal, w.journal.OpenMergeLabels())
			} else {
				requireOK(t, os.Mkdir(path, 0o700)) // atomic replace refuses special paths
			}
			w.batch(t.Context())
		})
	}
}

func TestMergeLabelSingleRequestTransport(t *testing.T) {
	const repo = "CrossTerra/signal"
	var connections, calls, redirects atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case fixtureRepo + "/pulls/1":
			if err := json.NewEncoder(w).Encode(labelPull(1, repo, "main", fixtureHead, "Title", "octo-cat")); err != nil {
				t.Error(err)
			}
		case fixtureRepo + "/pulls/2":
			// Drop after the server saw the request, with no HTTP response bytes.
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
		case fixtureRepo + "/pulls/3":
			http.Redirect(w, r, "/redirected", http.StatusFound)
		default:
			redirects.Add(1)
		}
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	w, _ := labelFixture(t, nil)
	// Use the production transport and redirect policy; only the fixture origin
	// is plain HTTP so no production TLS trust settings need to change.
	origin, err := url.Parse(server.URL)
	requireOK(t, err)
	w.h.binding.Origin = server.URL
	w.h.labelClient.Transport = egress.SingleRequestTransport([]string{egress.Address(origin)})
	a := addLabelProposal(t, w, repo, 1)
	b := addLabelProposal(t, w, repo, 2)
	c := addLabelProposal(t, w, repo, 3)
	w.batch(t.Context())
	if connections.Load() != 3 || calls.Load() != 3 || redirects.Load() != 0 {
		t.Fatalf("connections=%d calls=%d redirects=%d", connections.Load(), calls.Load(), redirects.Load())
	}
	if w.data.Entries[a.ID].Title != "Title" || w.data.Entries[b.ID].State != approval.MergeLabelFailed || w.data.Entries[c.ID].State != approval.MergeLabelFailed {
		t.Fatal("unexpected label results over production transport")
	}
}

func TestMergeLabelCadenceCoalescesAndSurvivesPanicSaving(t *testing.T) {
	const repo = "CrossTerra/signal"
	const tokenText = "fixture-read"
	const panicText = "private panic detail"
	key := secret(tokenText)
	w, at := labelFixture(t, func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/1") {
			return jsonReply(http.StatusOK, labelPull(1, repo, "main", fixtureHead, "First title", "octo-cat")), nil
		}
		return jsonReply(http.StatusOK, labelPull(2, repo, "main", fixtureHead, "Second title", "octo-cat")), nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var elapsed atomic.Int64
	clock := func() time.Time { return at.Add(time.Duration(elapsed.Load())) }
	w.h.now = clock
	var opens atomic.Int32
	w.h.read = func() (keychain.Secret, error) {
		if opens.Add(1) == 1 {
			return key, nil
		}
		return secret(tokenText), nil
	}
	one := addLabelProposal(t, w, repo, 1)
	save := w.save
	panicking, proceed := make(chan struct{}), make(chan struct{})
	panicked := false
	w.save = func(data *approval.MergeLabelSnapshot, at time.Time) bool {
		if !panicked && data.Entries[one.ID].State == approval.MergeLabelReady {
			panicked = true
			if !key.Same(secret(strings.Repeat("\x00", len(tokenText)))) {
				t.Error("sidecar save ran with the read token still live")
			}
			close(panicking)
			select {
			case <-proceed:
				panic(panicText)
			case <-ctx.Done():
				return false
			}
		}
		return save(data, at)
	}
	tick, delays := make(chan time.Time, 1), make(chan time.Duration)
	done := make(chan struct{})
	tick <- clock()
	recordDelay := func(d time.Duration) {
		select {
		case delays <- d:
		case <-ctx.Done():
		}
	}
	go func() {
		defer close(done)
		w.run(ctx, clock, tick, recordDelay, func() { recordDelay(-1) })
	}()
	defer func() { cancel(); <-done }()
	awaitDelay := func(want time.Duration) {
		t.Helper()
		select {
		case got := <-delays:
			if got != want {
				t.Fatalf("timer delay %v, want %v", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("worker did not reach the timer")
		}
	}
	select {
	case <-panicking:
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not reach the first batch's save")
	}
	two := addLabelProposal(t, w, repo, 2)
	elapsed.Store(int64(5 * time.Second))
	for range 50 {
		w.Wake()
	}
	if len(w.wake) != 1 {
		t.Fatal("expected a single queued wake")
	}
	close(proceed)
	awaitDelay(55 * time.Second) // first batch survived the panic
	awaitDelay(55 * time.Second) // queued wake cannot start before the cadence
	if opens.Load() != 1 {
		t.Fatal("wake bypassed cadence")
	}
	elapsed.Store(int64(time.Minute))
	tick <- clock()
	awaitDelay(time.Minute)
	data := w.journal.OpenMergeLabels().Snapshot()
	if data.Entries[two.ID].Title != "Second title" || data.Entries[one.ID].Title != "First title" {
		t.Fatal("later wake did not publish both labels")
	}

	if opens.Load() != 2 {
		t.Fatal("coalesced wake opened the vault more than once")
	}
}

func TestMergeLabelBatchDeadline(t *testing.T) {
	const repo = "CrossTerra/signal"
	var calls, opens int
	var deadline time.Time
	w, _ := labelFixture(t, func(req *http.Request) (*http.Response, error) {
		calls++
		if got, ok := req.Context().Deadline(); !ok || !got.Equal(deadline) {
			t.Errorf("request deadline %v, want batch cutoff %v", got, deadline)
		}
		return jsonReply(http.StatusOK, labelPull(1, repo, "main", fixtureHead, "Title", "octo-cat")), nil
	})
	p := addLabelProposal(t, w, repo, 1)
	pin, err := pinMerge(p.Params)
	requireOK(t, err)
	w.h.read = func() (keychain.Secret, error) { opens++; return secret("fixture-read"), nil }
	jobs := []mergeLabelJob{{p.ID, pin}}
	w.lookupUntil(t.Context(), jobs, time.Now().Add(-time.Second))
	if opens != 0 || calls != 0 {
		t.Fatal("expired batch started I/O")
	}
	deadline = time.Now().Add(mergeLabelDeadline / 2)
	w.lookupUntil(t.Context(), jobs, deadline)
	if opens != 1 || calls != 1 {
		t.Fatal("unexpired batch did not run")
	}
}

func TestMergeLabelYieldsToFinalReadsAndRecovery(t *testing.T) {
	for _, name := range []string{"github final", "github recovery", "slack final", "slack recovery"} {
		t.Run(name, func(t *testing.T) {
			const repo = "CrossTerra/signal"
			dir := filepath.Join(t.TempDir(), "journal")
			j, err := approval.OpenJournal(dir, time.Now(), "")
			requireOK(t, err)
			defer j.Close()
			var foreground *budget
			var release func()
			var opens, reads int
			p, err := New(Settings{GitHub: &GitHubSettings{Origin: githubHost, UserID: 123},
				Slack: &SlackSettings{Workspace: "T1", UserID: "U1"}}, dir, time.Now,
				func([]string) http.RoundTripper {
					return tripFunc(func(req *http.Request) (*http.Response, error) {
						reads++
						var err error
						release, err = foreground.enter()
						requireOK(t, err)
						if req.Context().Err() != context.Canceled {
							t.Error("foreground did not cancel the batch")
						}
						return nil, context.Canceled
					})
				})
			requireOK(t, err)
			switch name {
			case "github final":
				foreground = p.github.final
			case "github recovery":
				foreground = p.github.recovery
			case "slack final":
				foreground = p.slack.final
			case "slack recovery":
				foreground = p.slack.recovery
			}
			p.github.read = func() (keychain.Secret, error) { opens++; return secret("fixture-read"), nil }
			w := p.NewMergeLabeler(j, j.OpenMergeLabels())
			addLabelProposal(t, w, repo, 1)
			addLabelProposal(t, w, repo, 2)
			hold, err := foreground.enter()
			requireOK(t, err)
			w.batch(t.Context())
			hold()
			if opens != 0 {
				t.Fatal("worker opened vault with foreground slot held")
			}
			w.batch(t.Context())
			if release != nil {
				release()
			}
			if opens != 1 || reads != 1 || len(w.data.GitHubReads) != 1 {
				t.Fatal("preempted read not charged or batch continued")
			}
		})
	}
}
