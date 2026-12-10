//go:build goexperiment.synctest

package approvalserve

import (
	"context"
	"crypto/sha256"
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
	for _, tc := range []struct {
		name, state, fault, want, reason string
		retry                            bool
	}{
		{"optional Bugbot check", "UNSTABLE", "", "executed", "", false},
		{"required CI check", "BLOCKED", "", "executed", "", false},
		{"neutral direct Bugbot run", "BLOCKED", "direct neutral", "blocked", "gates_blocked", false},
		{"transport error", "BLOCKED", "transport", "executed", "", true},
		{"unreadable gate", "UNSTABLE", "malformed", "executed", "", true},
		{"unavailable until expiry", "BLOCKED", "transport", "expired", "deadline_passed", true},
		{"transient final read", "BLOCKED", "final read", "executed", "", true},
		{"final REST mergeability unknown", "BLOCKED", "final REST unknown", "executed", "", true},
		{"final GraphQL mergeability unknown", "BLOCKED", "final GraphQL unknown", "executed", "", true},
		{"strict final merge state", "BLOCKED", "final unstable", "blocked", "final_checks_refused", false},
		{"destination changed", "BLOCKED", "wrong number", "blocked", "destination_changed", false},
		{"read account mismatch", "BLOCKED", "wrong account", "blocked", "account_mismatch", false},
		{"read credential refused", "BLOCKED", "401", "blocked", "unauthorized", false},
		{"pull request missing", "BLOCKED", "404", "blocked", "not_found", false},
		{"reviews missing", "BLOCKED", "reviews 404", "executed", "", true},
		{"check runs missing", "BLOCKED", "runs 404", "executed", "", true},
		{"commit statuses missing", "BLOCKED", "statuses 404", "executed", "", true},
		{"pull request recheck missing", "BLOCKED", "recheck 404", "executed", "", true},
		{"final gates missing", "BLOCKED", "final graph 404", "executed", "", true},
		{"status 404 does not mask a moved head", "BLOCKED", "moved with 404", "blocked", "head_moved", false},
		{"check run 404 does not mask changes requested", "BLOCKED", "review with 404", "blocked", "changes_requested", false},
		{"recheck 404 does not mask initial changes requested", "BLOCKED", "decision with 404", "blocked", "changes_requested", false},
		{"gate permission refused", "BLOCKED", "403", "blocked", "forbidden", false},
		{"gate rate limited", "BLOCKED", "rate limit", "executed", "", true},
		{"private workflow fallback", "CLEAN", "workflow green", "executed", "", false},
		{"private rollup failure", "BLOCKED", "workflow bugbot failed", "blocked", "gates_blocked", false},
		{"private rollup throttled in GraphQL", "BLOCKED", "workflow rollup rate", "executed", "", true},
		{"private rollup exceeds page budget", "BLOCKED", "workflow rollup cap", "executed", "", true},
		{"temporarily absent rollup with visible review", "BLOCKED", "workflow review no rollup", "executed", "", true},
		{"private final rollup throttled in GraphQL", "BLOCKED", "workflow final rollup rate", "executed", "", true},
		{"temporarily absent final rollup with visible review", "BLOCKED", "workflow review final no rollup", "executed", "", true},
		{"private rollup permission revoked", "BLOCKED", "workflow rollup forbidden", "blocked", "gates_blocked", false},
		{"private Bugbot result unreadable", "CLEAN", "workflow no rollup", "pending", "", false},
		{"private Bugbot review fallback", "CLEAN", "workflow review", "executed", "", false},
		{"rollup approval cannot use a review at final", "CLEAN", "workflow review final", "blocked", "gates_blocked", false},
		{"rollup approval cannot use a review while polling", "BLOCKED", "workflow review poll", "blocked", "gates_blocked", false},
		{"private review with delivery opted in", "CLEAN", "workflow delivery", "pending", "", false},
		{"private head without CI", "BLOCKED", "workflow empty", "expired", "deadline_passed", false},
		{"private workflow failure", "BLOCKED", "workflow red", "blocked", "gates_blocked", false},
		{"private failed workflow with another running", "BLOCKED", "workflow mixed", "blocked", "gates_blocked", false},
		{"private failing commit status", "BLOCKED", "workflow status red", "blocked", "gates_blocked", false},
		{"private required Bugbot still pending after CI", "BLOCKED", "workflow bugbot pending", "executed", "", false},
		{"private GitHub block persists with pending Bugbot", "BLOCKED", "workflow bugbot stays blocked", "expired", "deadline_passed", false},
		{"poll cannot downgrade", "BLOCKED", "poll downgrade", "blocked", "gates_blocked", false},
		{"final cannot downgrade", "BLOCKED", "final downgrade", "blocked", "gates_blocked", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := options(t).StateDir
			seedFastVault(t, dir)
			synctest.Run(func() {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var phase, puts, polls atomic.Int32
				var readRuns, writeRuns, finalRollups atomic.Int32
				private := strings.HasPrefix(tc.fault, "workflow ")
				const permission = `{"message":"Resource not accessible by personal access token"}`
				base := new(gitProviderFixture).transport(t)
				providers, err := actionexec.New(actionexec.Settings{GitHub: &actionexec.GitHubSettings{Origin: "https://github.fixture.test", UserID: 123}}, dir, time.Now, func([]string) http.RoundTripper {
					return transportFunc(func(req *http.Request) (*http.Response, error) {
						write := req.Header.Get("Authorization") == "Bearer "+mergeWrite
						n := phase.Load()
						state, bugbot, ci := "CLEAN", fixtureCheckPassed, fixtureCheckPassed
						if n == 0 && tc.state != "CLEAN" {
							state = tc.state
							const pending = `"status":"in_progress","conclusion":null`
							if state == "UNSTABLE" {
								bugbot = pending
							} else {
								ci = pending
							}
						}
						if n == 1 && tc.fault == "workflow bugbot pending" || tc.fault == "workflow bugbot stays blocked" {
							state = "BLOCKED" // GitHub does not say whether required Bugbot is pending or failed.
						}
						switch req.Method + " " + req.URL.Path {
						case "GET /user":
							if !write && n > 0 {
								polls.Add(1)
								if n == 1 && tc.fault == "wrong account" {
									return fixtureTransportAnswer(200, `{"id":999,"type":"User"}`)
								}
								if n == 1 && tc.fault == "401" {
									return fixtureTransportAnswer(401, `{"message":"Bad credentials"}`)
								}
							}
							if n == 1 && (!write && tc.fault == "transport" || write && tc.fault == "final read") {
								return nil, errors.New("fixture transport failure")
							}
						case "GET /repos/Fixture/repo/pulls/1":
							number, mergeable := "1", "true"
							if n == 1 && !write {
								if tc.fault == "404" {
									return fixtureTransportAnswer(404, `{"message":"Not Found"}`)
								}
								if tc.fault == "wrong number" {
									number = "2"
								}
							}
							if n == 1 && write && tc.fault == "final REST unknown" {
								mergeable, state = "null", "UNKNOWN"
							}
							return fixtureTransportAnswer(200, `{"number":`+number+`,"state":"open","merged":false,"mergeable":`+mergeable+`,"mergeable_state":"`+strings.ToLower(state)+`","base":{"ref":"main","sha":"`+mergeSHA+`","repo":{"id":456,"full_name":"Fixture/repo"}},"head":{"sha":"`+mergeHead+`"}}`)
						case "POST /graphql":
							var payload struct {
								Query     string
								Variables map[string]any
							}
							err := json.NewDecoder(req.Body).Decode(&payload)
							req.Body.Close()
							if err != nil {
								t.Error("invalid GraphQL request", err)
								return nil, err
							}
							if strings.HasPrefix(payload.Query, "query BeaconBugbotRollup(") {
								if n == 1 && write {
									finalRollups.Add(1)
								}
								if payload.Variables["head"] != mergeHead {
									t.Error("rollup did not request the pinned head")
								}
								switch tc.fault {
								case "workflow no rollup", "workflow review", "workflow delivery":
									return fixtureTransportAnswer(200, `{"data":{"repository":{"nameWithOwner":"Fixture/repo","object":{"oid":"`+mergeHead+`","statusCheckRollup":null}}},"errors":[{"type":"FORBIDDEN"}]}`)
								case "workflow review final", "workflow review poll":
									if write && tc.fault == "workflow review final" || n > 0 && tc.fault == "workflow review poll" {
										return fixtureTransportAnswer(403, permission)
									}
								case "workflow rollup rate", "workflow final rollup rate":
									if n == 1 && (tc.fault == "workflow rollup rate" || write) {
										return fixtureTransportAnswer(200, `{"errors":[{"type":"RATE_LIMITED"}],"data":null}`)
									}
								case "workflow rollup cap":
									if n == 1 {
										return fixtureTransportAnswer(200, `{"data":{"repository":{"nameWithOwner":"Fixture/repo","object":{"oid":"`+mergeHead+`","statusCheckRollup":{"contexts":{"totalCount":1001,"pageInfo":{"hasNextPage":true,"endCursor":"more"},"nodes":[]}}}}}}`)
									}
								case "workflow review no rollup", "workflow review final no rollup":
									if n == 1 && (tc.fault == "workflow review no rollup" || write) {
										return fixtureTransportAnswer(200, `{"data":{"repository":{"nameWithOwner":"Fixture/repo","object":{"oid":"`+mergeHead+`","statusCheckRollup":null}}}}`)
									}
								case "workflow rollup forbidden":
									if n == 1 {
										return fixtureTransportAnswer(403, permission)
									}
								}
								status, conclusion := "COMPLETED", `"SUCCESS"`
								if n == 1 && tc.fault == "workflow bugbot failed" {
									conclusion = `"FAILURE"`
								}
								if n == 1 && tc.fault == "workflow bugbot pending" || tc.fault == "workflow bugbot stays blocked" {
									status, conclusion = "IN_PROGRESS", `null`
								}
								return fixtureTransportAnswer(200, `{"data":{"repository":{"nameWithOwner":"Fixture/repo","object":{"oid":"`+mergeHead+`","statusCheckRollup":{"contexts":{"totalCount":1,"pageInfo":{"hasNextPage":false},"nodes":[{"__typename":"CheckRun","id":"check-1","name":"Cursor Bugbot","status":"`+status+`","conclusion":`+conclusion+`,"checkSuite":{"commit":{"oid":"`+mergeHead+`"},"app":{"id":"app-2","slug":"cursor"}}}]}}}}}}`)
							}
							recheck := strings.HasPrefix(payload.Query, "query BeaconPR(")
							if n == 1 && (tc.fault == "final graph 404" && write || recheck && (tc.fault == "recheck 404" || tc.fault == "decision with 404")) {
								return fixtureTransportAnswer(404, `{"message":"Not Found"}`)
							}
							if n == 1 && recheck && tc.fault == "moved with 404" {
								return fixtureTransportAnswer(200, fixtureMergeGraph(mergeSHA, state))
							}
							if n == 1 && tc.fault == "decision with 404" {
								return fixtureTransportAnswer(200, strings.Replace(fixtureMergeGraph(mergeHead, state), `"reviewDecision":null`, `"reviewDecision":"CHANGES_REQUESTED"`, 1))
							}
							if n == 1 && (tc.fault == "403" || tc.fault == "rate limit") {
								res, err := fixtureTransportAnswer(403, `{"message":"Resource not accessible by personal access token"}`)
								if tc.fault == "rate limit" {
									res.Header.Set("Retry-After", "60")
								}
								return res, err
							}
							if n == 1 && tc.fault == "malformed" {
								return fixtureTransportAnswer(200, `{"errors":[{"message":"HOSTILE PROVIDER TEXT"}],"data":{}}`)
							}
							if n == 1 && write && tc.fault == "final unstable" {
								state = "UNSTABLE"
							}
							if n == 1 && write && tc.fault == "final GraphQL unknown" {
								state = "UNKNOWN"
							}
							return fixtureTransportAnswer(200, fixtureMergeGraph(mergeHead, state))
						case "GET /repos/Fixture/repo/pulls/1/reviews":
							if strings.HasPrefix(tc.fault, "workflow review") || tc.fault == "workflow delivery" || tc.fault == "workflow bugbot failed" {
								return fixtureTransportAnswer(200, `[{"id":1,"state":"COMMENTED","commit_id":"`+mergeHead+`","user":{"id":2,"type":"Bot","login":"cursor[bot]"},"body":"<!-- BUGBOT_REVIEW -->\n✅ Bugbot reviewed your changes and found no new issues!\n"}]`)
							}
							if n == 1 && (tc.fault == "reviews 404" || tc.fault == "decision with 404") {
								return fixtureTransportAnswer(404, `{"message":"Not Found"}`)
							}
							if n == 1 && tc.fault == "review with 404" {
								return fixtureTransportAnswer(200, `[{"id":1,"user":{"id":4567},"state":"CHANGES_REQUESTED"}]`)
							}
						case "GET /repos/Fixture/repo/commits/" + mergeHead + "/check-runs":
							if n == 1 && tc.fault == "direct neutral" {
								bugbot = `"status":"completed","conclusion":"neutral"`
							}
							if private || (n == 1 && (tc.fault == "poll downgrade" && !write || tc.fault == "final downgrade" && write)) {
								return fixtureTransportAnswer(403, permission)
							}
							if n == 1 && (tc.fault == "runs 404" || tc.fault == "review with 404") {
								return fixtureTransportAnswer(404, `{"message":"Not Found"}`)
							}
							return fixtureTransportAnswer(200, fixtureMergeChecks(bugbot, ci))
						case "GET /repos/Fixture/repo/actions/runs":
							if req.URL.Query().Get("head_sha") != mergeHead {
								t.Error("Actions read did not pin the approved head")
							}
							if write {
								writeRuns.Add(1)
							} else {
								readRuns.Add(1)
							}
							status, conclusion := "completed", "success"
							if n == 0 && tc.state != "CLEAN" {
								status, conclusion = "in_progress", ""
							} else if tc.fault == "workflow red" {
								conclusion = "failure"
							}
							if n != 0 && tc.fault == "workflow empty" {
								return fixtureTransportAnswer(200, `{"total_count":0,"workflow_runs":[]}`)
							}
							if n != 0 && tc.fault == "workflow mixed" {
								return fixtureTransportAnswer(200, `{"total_count":2,"workflow_runs":[`+
									`{"id":20,"workflow_id":2,"run_number":1,"run_attempt":1,"head_sha":"`+mergeHead+`","status":"queued"},`+
									`{"id":21,"workflow_id":3,"run_number":1,"run_attempt":1,"run_started_at":"2026-12-01T00:00:00Z","head_sha":"`+mergeHead+`","status":"completed","conclusion":"failure"}]}`)
							}
							return fixtureTransportAnswer(200, `{"total_count":1,"workflow_runs":[{"id":20,"workflow_id":2,"run_number":1,"run_attempt":1,"run_started_at":"2026-12-01T00:00:00Z","head_sha":"`+mergeHead+`","status":"`+status+`","conclusion":"`+conclusion+`"}]}`)
						case "GET /repos/Fixture/repo/commits/" + mergeHead + "/status":
							if n != 0 && tc.fault == "workflow status red" {
								return fixtureTransportAnswer(200, `{"total_count":1,"statuses":[{"context":"external CI","state":"failure"}],"sha":"`+mergeHead+`"}`)
							}
							if n == 1 && (tc.fault == "statuses 404" || tc.fault == "moved with 404") {
								return fixtureTransportAnswer(404, `{"message":"Not Found"}`)
							}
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
				if tc.fault == "workflow delivery" {
					j.SetSignalRecordActions([]approval.Action{approval.MergeWhenReadyRecords})
				}
				read, err := keychain.FromString(mergeRead)
				must(t, err)
				write, err := keychain.FromString(mergeWrite)
				must(t, err)
				key := make([]byte, 32)
				must(t, providers.SaveSlot(ctx, "github-read", read, key))
				must(t, providers.SaveSlot(ctx, "github-write", write, key))
				read.Clear()
				write.Clear()
				r := approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: deferredParams()}
				r.Params["deadline"] = time.Now().UTC().Add(12 * time.Minute).Format(time.RFC3339)
				d := newDispatcher(ctx, j, time.Now, providers.Handlers())
				peer := approval.PeerLabel{}
				if tc.fault == "workflow green" {
					const enrollment = "fixture vault"
					must(t, approval.EnrollPasskey(dir, 0, time.Now(), []byte(enrollment), func([]byte) error { return nil }, func() error { return nil }))
					d.windowState = func() (approval.WindowGuard, error) {
						return approval.WindowGuard{VaultHash: sha256.Sum256([]byte(enrollment)), Changed: func() approval.WindowEnd { return "" }}, nil
					}
					must(t, d.submitWindow(providers.WindowTokens, nil, []byte("fixture"), make([]byte, 32), key, nil, approval.NewWindowGrant(time.Now())))
					must(t, d.wait())
					w, err := j.Window(time.Now())
					must(t, err)
					peer.Window = &approval.WindowPeer{Sequence: w.Sequence, PID: 15, PIDVersion: 7, UniqueID: 8,
						AuditSession: 100001, ServiceSession: 100001, Coalitions: [2]uint64{3, 4}, ServiceCoalitions: [2]uint64{1, 2}, HoldsConnection: true}
				}
				p, err := j.Add(r, peer, time.Now())
				must(t, err)
				plan, err := d.handlers[approval.Merge].Resolve(ctx, p)
				if tc.fault == "workflow no rollup" {
					var refused approval.Refusal
					if !errors.As(err, &refused) || refused.Code != approval.BugbotResultNotReadable || refused.Detail != "Bugbot result not readable with this token" || puts.Load() != 0 {
						t.Fatalf("expected specific unreadable Bugbot refusal, got %+v", refused)
					}
					return
				}
				if tc.fault == "workflow delivery" {
					var refused approval.Refusal
					if !errors.As(err, &refused) || refused.Code != "check_evidence_local_only" {
						t.Fatalf("opted-in review fallback was not refused at review: %v", err)
					}
					// Exercise the write barrier independently of the resolve refusal.
					local := p
					local.SignalLocalOnly = true
					plan, err := d.handlers[approval.Merge].Resolve(ctx, local)
					must(t, err)
					f, err := plan.Freeze(p, "")
					must(t, err)
					must(t, d.submit([]approval.Frozen{f}, []byte("fixture"), nil, key, nil))
					must(t, d.wait())
					v, _, err := j.Get(p.ID, time.Now())
					must(t, err)
					if v.Status != "blocked" || v.MergeReason != "final_checks_refused" || v.GateReasons[3] != approval.BugbotCheckReview ||
						puts.Load() != 0 || writeRuns.Load() != 2 {
						t.Fatalf("fallback should stop at the write barrier: %s (%s), gates %v, %d writes", v.Status, v.MergeReason, v.GateReasons, puts.Load())
					}
					later, err := j.Add(r, approval.PeerLabel{}, time.Now())
					must(t, err)
					wantTypes := []string{"app.action.proposed", "app.action.approved", "app.action.blocked", "app.action.proposed"}
					var delivered int
					drain, err := j.Drain(ctx, approval.SignalIdentity{Person: "act_01m6a6ft00e40r2081040g2081", Handle: "fixture"},
						recordsFunc(func(_ context.Context, data []byte) approval.RecordAnswer {
							var rec struct {
								Type     string
								Metadata struct {
									Proposal string
									Gates    approval.MergeGates `json:"gate_reasons"`
								}
							}
							must(t, json.Unmarshal(data, &rec))
							if delivered >= len(wantTypes) || rec.Type != wantTypes[delivered] ||
								delivered == 2 && rec.Metadata.Gates[3] != "not_evaluated" || delivered == 3 && rec.Metadata.Proposal != later.ID {
								t.Fatalf("unexpected delivery %d: %s", delivered, data)
							}
							delivered++
							return approval.RecordAnswer{EventID: "evt_01m6a6ft00e40r2081040g2081"}
						}))
					must(t, err)
					if delivered != len(wantTypes) || drain.Stopped != "" || drain.Retry {
						t.Fatalf("blocked fallback held up later records: %+v", drain)
					}
					return
				}
				must(t, err)
				if tc.fault == "workflow green" {
					if plan.Facts["Gate verdict"] != "ready" || plan.MergeEvidence != approval.MergeEvidenceBugbotRollup {
						t.Fatal("review did not resolve to ready using workflow runs", plan.Facts)
					}
					if text, _ := plan.Facts["Bugbot evidence"].(string); !strings.Contains(text, "status rollup") {
						t.Fatal("review did not show where Beacon read Bugbot")
					}
					must(t, d.windowDispatch(p.ID))
					must(t, d.wait())
					v, _, err := j.Get(p.ID, time.Now())
					must(t, err)
					if v.Status != "executed" || puts.Load() != 1 || readRuns.Load() != 3 || writeRuns.Load() != 2 ||
						v.WindowSequence == 0 || v.Frozen == nil || v.Frozen.MergeEvidence != approval.MergeEvidenceBugbotRollup ||
						v.GateReasons[3] != "bugbot_check_successful" {
						t.Fatalf("expected resolve, standing preflight, poll and final using workflow runs: status=%s reads=%d/%d gates=%v", v.Status, readRuns.Load(), writeRuns.Load(), v.GateReasons)
					}
					must(t, j.Close())
					replay, err := approval.OpenJournal(dir, time.Now(), "")
					must(t, err)
					defer replay.Close()
					v, _, err = replay.Get(p.ID, time.Now())
					must(t, err)
					if v.Status != "executed" || v.Frozen.MergeEvidence != approval.MergeEvidenceBugbotRollup {
						t.Fatal("workflow-run approval did not replay", v.Status)
					}
					return
				}
				if tc.fault == "workflow review" || tc.fault == "workflow review final" {
					mode := approval.MergeEvidenceBugbotReview
					if tc.fault == "workflow review final" {
						mode = approval.MergeEvidenceBugbotRollup
					}
					if plan.Facts["Gate verdict"] != "ready" || plan.MergeEvidence != mode {
						t.Fatalf("expected ready on %s, got %v %s", mode, plan.Facts, plan.MergeEvidence)
					}
					f, err := plan.Freeze(p, "")
					must(t, err)
					must(t, d.submit([]approval.Frozen{f}, []byte("fixture"), nil, key, nil))
					must(t, d.wait())
					v, _, err := j.Get(p.ID, time.Now())
					must(t, err)
					if v.Status != tc.want || v.MergeReason != tc.reason || (puts.Load() == 1) != (tc.want == "executed") {
						t.Fatalf("unexpected final result: %s %s, gates %v, writes %d", v.Status, v.MergeReason, v.GateReasons, puts.Load())
					}
					return
				}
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
				if tc.fault == "workflow empty" {
					v, _, err := j.Get(p.ID, time.Now())
					must(t, err)
					if v.Status != "waiting" || v.GateReasons[1] != "no_checks" || v.GateReasons[5] != "clean" || puts.Load() != 0 || writeRuns.Load() != 0 {
						t.Fatal("empty CI did not wait at a clean merge state", v.Status, v.GateReasons)
					}
				} else if tc.fault == "workflow bugbot pending" || tc.fault == "workflow bugbot stays blocked" {
					v, _, err := j.Get(p.ID, time.Now())
					must(t, err)
					if v.Status != "waiting" || v.GateReasons[1] != "checks_passed_or_skipped" ||
						v.GateReasons[3] != "bugbot_check_pending" || v.GateReasons[5] != "blocked" ||
						puts.Load() != 0 || writeRuns.Load() != 0 {
						t.Fatalf("expected to wait with green CI and a GitHub block; got %s %v", v.Status, v.GateReasons)
					}
					phase.Store(2)
				} else if tc.retry {
					v, _, err := j.Get(p.ID, time.Now())
					must(t, err)
					if v.Status != "waiting" || v.Version != before.Version || v.GateReasons != before.GateReasons || puts.Load() != 0 {
						t.Fatal("incomplete evidence changed the grant", v.Status, v.GateReasons)
					}
					if strings.Contains(tc.fault, "final") && private && finalRollups.Load() != 1 {
						t.Fatal("did not reach the final evidence read")
					}
					if tc.want != "expired" {
						phase.Store(2)
					}
				} else if tc.want == "blocked" {
					v, _, err := j.Get(p.ID, time.Now())
					must(t, err)
					if (tc.fault == "workflow bugbot failed" || tc.fault == "direct neutral") && v.GateReasons[3] != "bugbot_check_not_successful" {
						t.Fatalf("non-successful Bugbot result was not recorded: %v", v.GateReasons)
					}
					if tc.fault == "workflow rollup forbidden" && v.GateReasons[3] != approval.BugbotResultNotReadable {
						t.Fatalf("lost the definite permission refusal: %v", v.GateReasons)
					}
					if v.Status != "blocked" || len(d.mergeSlots) != 0 || puts.Load() != 0 {
						t.Fatal("definite refusal did not stop immediately and release the slot", v.Status)
					}
					if strings.HasSuffix(tc.fault, "with 404") && v.GateReasons != before.GateReasons {
						t.Fatal("partial evidence rewrote the last full snapshot", v.GateReasons)
					}
					if tc.fault == "workflow mixed" && v.GateReasons[1] != "check_run_failed" {
						t.Fatal("running workflow masked a different failed workflow", v.GateReasons)
					}
				}
				time.Sleep(15 * time.Minute)
				synctest.Wait()
				must(t, d.wait())
				v, _, err := j.Get(p.ID, time.Now())
				must(t, err)
				if v.Status != tc.want || v.MergeReason != tc.reason || puts.Load() > 1 || (puts.Load() == 1) != (tc.want == "executed") || len(d.mergeSlots) != 0 ||
					tc.want == "blocked" && polls.Load() != 1 {
					t.Fatalf("got %s (%s), %d writes and %d parked credentials", v.Status, v.MergeReason, puts.Load(), len(d.mergeSlots))
				}
				if !private && tc.want == "executed" && (v.Frozen.MergeEvidence != "" || readRuns.Load() != 0 || writeRuns.Load() != 0) {
					t.Fatal("readable check runs did not retain the direct evidence path")
				}
				assertCredentialNotOnDisk(t, dir)
			})
		})
	}
}
