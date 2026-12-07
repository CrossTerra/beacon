//go:build goexperiment.synctest

package approvalserve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

func TestDeferredMergeProviderPolling(t *testing.T) {
	for _, tc := range []struct{ name, state, fault, want string }{
		{"optional Bugbot check", "UNSTABLE", "", "executed"},
		{"required CI check", "BLOCKED", "", "executed"},
		{"transport error", "BLOCKED", "transport", "executed"},
		{"unreadable gate", "UNSTABLE", "malformed", "executed"},
		{"unavailable until expiry", "BLOCKED", "transport", "expired"},
		{"transient final read", "BLOCKED", "final read", "executed"},
		{"strict final merge state", "BLOCKED", "final unstable", "blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := options(t).StateDir
			seedFastVault(t, dir)
			synctest.Run(func() {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var phase, puts atomic.Int32
				base := new(gitProviderFixture).transport(t)
				providers, err := actionexec.New(actionexec.Settings{GitHub: &actionexec.GitHubSettings{Origin: "https://github.fixture.test", UserID: 123}}, dir, time.Now, func([]string) http.RoundTripper {
					return transportFunc(func(req *http.Request) (*http.Response, error) {
						write := req.Header.Get("Authorization") == "Bearer "+mergeWrite
						n := phase.Load()
						state, bugbot, ci := "CLEAN", fixtureCheckPassed, fixtureCheckPassed
						if n == 0 {
							state = tc.state
							const pending = `"status":"in_progress","conclusion":null`
							if state == "UNSTABLE" {
								bugbot = pending
							} else {
								ci = pending
							}
						}
						switch req.Method + " " + req.URL.Path {
						case "GET /user":
							if n == 1 && (!write && tc.fault == "transport" || write && tc.fault == "final read") {
								return nil, errors.New("fixture transport failure")
							}
						case "GET /repos/Fixture/repo/pulls/1":
							return fixtureTransportAnswer(200, `{"number":1,"state":"open","merged":false,"mergeable":true,"mergeable_state":"`+strings.ToLower(state)+`","base":{"ref":"main","sha":"`+mergeSHA+`","repo":{"id":456,"full_name":"Fixture/repo"}},"head":{"sha":"`+mergeHead+`"}}`)
						case "POST /graphql":
							if n == 1 && tc.fault == "malformed" {
								return fixtureTransportAnswer(200, `{"errors":[{"message":"HOSTILE PROVIDER TEXT"}],"data":{}}`)
							}
							if n == 1 && write && tc.fault == "final unstable" {
								state = "UNSTABLE"
							}
							return fixtureTransportAnswer(200, fixtureMergeGraph(mergeHead, state))
						case "GET /repos/Fixture/repo/commits/" + mergeHead + "/check-runs":
							return fixtureTransportAnswer(200, fixtureMergeChecks(bugbot, ci))
						case "GET /repos/Fixture/repo/commits/" + mergeHead + "/status":
							return fixtureTransportAnswer(200, `{"total_count":0,"statuses":[],"sha":"`+mergeHead+`"}`)
						case "PUT /repos/Fixture/repo/pulls/1/merge":
							puts.Add(1)
							var body map[string]string
							if err := json.NewDecoder(req.Body).Decode(&body); err != nil || !write || body["sha"] != mergeHead || body["merge_method"] != "rebase" {
								t.Error("write did not use the approved token, head and method")
							}
							req.Body.Close()
							return fixtureTransportAnswer(200, `{"merged":true,"sha":"`+mergeSHA+`"}`)
						}
						return base.RoundTrip(req)
					})
				})
				must(t, err)
				j, err := approval.OpenJournal(dir, time.Now(), "")
				must(t, err)
				defer j.Close()
				read, err := keychain.FromString(mergeRead)
				must(t, err)
				write, err := keychain.FromString(mergeWrite)
				must(t, err)
				key := make([]byte, 32)
				must(t, providers.Save(ctx, "github", read, write, key))
				read.Clear()
				write.Clear()
				r := approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: deferredParams()}
				r.Params["deadline"] = time.Now().UTC().Add(12 * time.Minute).Format(time.RFC3339)
				p, err := j.Add(r, approval.PeerLabel{}, time.Now())
				must(t, err)
				d := newDispatcher(ctx, j, time.Now, providers.Handlers())
				plan, err := d.handlers[approval.Merge].Resolve(ctx, p)
				must(t, err)
				if plan.Facts["Gate verdict"] != "waiting" {
					t.Fatal("review did not show pending checks", plan.Facts)
				}
				f, err := plan.Freeze(p, "")
				must(t, err)
				must(t, d.submit([]approval.Frozen{f}, []byte("fixture"), nil, key, nil))
				synctest.Wait()
				before, _, err := j.Get(p.ID, time.Now())
				must(t, err)
				if before.Status != "waiting" || before.GateReasons[5] != strings.ToLower(tc.state) || puts.Load() != 0 {
					t.Fatal("first poll did not wait", before.Status, before.GateReasons)
				}
				phase.Store(1)
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if tc.fault == "transport" || tc.fault == "malformed" || tc.fault == "final read" {
					v, _, err := j.Get(p.ID, time.Now())
					must(t, err)
					if v.Status != "waiting" || v.Version != before.Version || v.GateReasons != before.GateReasons || puts.Load() != 0 {
						t.Fatal("incomplete evidence changed the grant", v.Status, v.GateReasons)
					}
					if tc.want != "expired" {
						phase.Store(2)
					}
				}
				time.Sleep(15 * time.Minute)
				synctest.Wait()
				must(t, d.wait())
				v, _, err := j.Get(p.ID, time.Now())
				must(t, err)
				if v.Status != tc.want || puts.Load() > 1 || (puts.Load() == 1) != (tc.want == "executed") || len(d.mergeSlots) != 0 {
					t.Fatalf("got %s (%s), %d writes and %d parked credentials", v.Status, v.MergeReason, puts.Load(), len(d.mergeSlots))
				}
				assertCredentialNotOnDisk(t, dir)
			})
		})
	}
}
