package approvalserve

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/vault"
)

func TestServePlaybookSessionRequiresVerifiedAssistant(t *testing.T) {
	for _, tc := range []struct {
		name            string
		manifest        int // 0: administrator-made, 1 or 2: preparation version
		legacyAssistant bool
		unreadable      bool
		pairing         string // expected startup evidence from pairing-status, not FYI authorization
		inboxReady      bool
		wantReason      string
		missingQueue    bool
	}{
		{name: "legacy_configured", pairing: "legacy_configured", inboxReady: true, wantReason: "not_paired"},
		{name: "legacy_vault_unreadable", legacyAssistant: true, unreadable: true, pairing: "unknown", wantReason: "not_paired"},
		{name: "v1_without_assistant", manifest: 1, pairing: "paired", wantReason: "not_paired"},
		{name: "v2_with_assistant", manifest: 2, pairing: "paired", inboxReady: true},
		{name: "v2_missing_owner_queue", manifest: 2, pairing: "paired", wantReason: approval.SignalCapabilityMissing, missingQueue: true},
		{name: "legacy_with_verified_assistant", legacyAssistant: true, pairing: "paired", inboxReady: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const person = "act_01m6a6ft00e40r2081040g2081"
			const appActor = "act_01m6a6ft00e40r2081040g2082"
			const collectorActor = "act_01m6a6ft00e40r2081040g2083"
			const assistantActor = "act_01m6a6ft00e40r2081040g2084"
			key := func(tag, fill byte) []byte {
				return []byte("sig_01m6a6ft00e40r2081040g208" + string(tag) + "_" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32)))
			}
			appKey, collectorKey, assistantKey := key('5', 'a'), key('6', 'c'), key('7', 's')
			fyi := approval.ReleaseFYI{ID: "evt_01m0000000e008000000000001", Scope: "org", Release: 1, ReleasedAt: proposedAt}
			caps := egresstest.CapabilitiesReply(t)
			if tc.missingQueue {
				caps = egresstest.CapabilitiesReply(t, "playbook.owner_queue")
			}
			fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", string(appKey)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+string(appKey) {
					t.Error("fixture read did not use the bound approval app")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				switch r.URL.RequestURI() {
				case approval.SignalCapabilitiesPath:
					fmt.Fprint(w, caps)
				case "/api/questions":
					fmt.Fprint(w, `{"questions":[]}`)
				case "/api/queue?limit=1&text=false&person=" + person:
					if tc.missingQueue {
						t.Error("missing owner queue capability still made a playbook request")
					}
					_ = json.NewEncoder(w).Encode(approval.Object{"person": approval.Object{"id": person},
						"playbook_asks": []any{}, "playbook_fyis": []approval.ReleaseFYI{fyi}, "playbook_drafts": []any{}})
				default:
					t.Error("unexpected fixture endpoint")
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(fake.Close)
			origin := fake.URL
			if tc.manifest == 1 {
				// v1 requires HTTPS. Leave its loopback poll unavailable (the fixture
				// speaks HTTP), so this case must be refused before inbox readiness.
				origin = "https://" + strings.TrimPrefix(origin, "http://")
			}

			opts := options(t)
			opts.ListenReview = func() ([]net.Listener, error) { return nil, nil }
			opts.CheckOrigin = true
			dir := opts.StateDir
			must(t, localstate.Save(dir, opts.Origin))
			seedFastVault(t, dir)
			j, err := approval.OpenJournal(dir, opts.Now(), "")
			must(t, err)
			journal := j.ID()
			must(t, j.Close())
			legacyCollector := vault.SignalCollectorBinding(origin, "fixture-collector")
			if tc.manifest == 0 {
				must(t, approval.WritePrivate(filepath.Join(dir, "action-providers.json"), fmt.Appendf(nil,
					`{"signal":{"origin":%q,"actor_id":%q,"person_id":%q,"handle":"fixture"}}`, origin, appActor, person)))
				must(t, vault.Put(dir, vault.SignalRecordBinding(origin, appActor), string(appKey)))
				must(t, vault.Put(dir, legacyCollector, string(collectorKey)))
			}
			func() {
				if tc.manifest == 0 && !tc.legacyAssistant {
					return
				}
				lock, err := approval.LockOffline(dir)
				must(t, err)
				defer lock.Close()
				u, err := vault.BeginSignalPair(lock)
				must(t, err)
				defer u.Close()
				commit := vault.SignalPairCommit{Prepare: func(bool) error { return nil }, Check: lock.Check}
				if tc.manifest != 0 {
					p := localstate.SignalPreparation{Version: tc.manifest, Origin: origin, Person: person, Handle: "fixture",
						ApprovalActor: appActor, CollectorActor: collectorActor, Journal: journal,
						LocalBase: strings.Repeat("0", 64), VaultBase: fmt.Sprintf("%x", u.Base())}
					commit.Prepare = func(bool) error { return localstate.PrepareSignal(lock, p, nil, nil) }
					if tc.manifest == 2 {
						p.AssistantActor = assistantActor
						_, err = u.CommitPairing(t.Context(), p.Pair(), appKey, collectorKey, assistantActor, assistantKey, commit)
					} else {
						_, err = u.Commit(t.Context(), p.Pair(), appKey, collectorKey, commit)
					}
					must(t, err)
				} else if tc.legacyAssistant {
					must(t, u.CommitLegacySignal(t.Context(), origin, person, appActor, assistantActor, legacyCollector, appKey, assistantKey, commit))
				}
			}()
			if tc.unreadable {
				must(t, os.Chmod(filepath.Join(dir, "unattended.kdbx"), 0o644)) // fails the private-file check even as root
			}
			start(t, opts)

			call := func(ctx context.Context, req approval.Object) (approval.Object, error) {
				b, err := actsocket.Call(ctx, dir, req, 0)
				if err != nil {
					return nil, err
				}
				return approval.ParseObject(b)
			}
			wait, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			readWhenReady := func(op, field string) approval.Object {
				t.Helper()
				for {
					reply, err := call(wait, approval.Object{"op": op})
					if err == nil && reply[field] != nil {
						return reply
					}
					select {
					case <-tick.C:
					case <-wait.Done():
						t.Fatalf("%s not ready: %v (%v)", op, reply, err)
					}
				}
			}
			wantPairing := approval.Object{"paired": tc.pairing == "paired"}
			if tc.pairing != "unknown" {
				wantPairing["origin"], wantPairing["handle"] = origin, "fixture"
			}
			if got := readWhenReady("pairing-status", "paired"); !reflect.DeepEqual(got, wantPairing) {
				t.Fatalf("wrong startup pairing evidence: got %v, want %v", got, wantPairing)
			}
			var inbox approval.Object
			if tc.inboxReady {
				inbox = readWhenReady("playbook-inbox", "fyis")
				if rows, _ := inbox["fyis"].([]any); len(rows) != 1 {
					t.Fatalf("expected one FYI in the owner inbox: %v", inbox)
				}
			}

			for _, pin := range []struct{ origin, person, whenPaired string }{
				{origin, person, ""}, {origin + "/", person, "binding_mismatch"}, {origin, appActor, "binding_mismatch"},
			} {
				wantReason := tc.wantReason
				if wantReason == "" || tc.missingQueue && pin.whenPaired != "" {
					wantReason = pin.whenPaired
				}
				got, err := call(wait, approval.Object{"op": "playbook-session-fyis", "signal_origin": pin.origin, "person_id": pin.person})
				must(t, err)
				if wantReason != "" {
					want := approval.Object{"error": "unavailable", "reason": wantReason}
					if wantReason == approval.SignalCapabilityMissing {
						want["capability"] = "playbook.owner_queue"
					}
					if !reflect.DeepEqual(got, want) {
						t.Errorf("FYI reply for %v: got %v, want %v", pin, got, want)
					}
					continue
				}
				want := approval.Object{"fyis": inbox["fyis"], "more_fyis": inbox["more_fyis"], "review_origin": opts.Origin.URL()}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("FYI reply for paired assistant: got %v, want %v", got, want)
				}
			}
		})
	}
}
