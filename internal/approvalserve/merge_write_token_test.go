//go:build goexperiment.synctest

package approvalserve

import (
	"cmp"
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

// A private repository where the read token gets GitHub's personal-token 403
// on check runs and cannot see Bugbot in the rollup, while the write token
// reads check runs directly.
func TestDeferredMergeProvesBugbotWithTheWriteToken(t *testing.T) {
	const (
		success   = `"status":"completed","conclusion":"success"`
		neutral   = `"status":"completed","conclusion":"neutral"`
		failure   = `"status":"completed","conclusion":"failure"`
		pending   = `"status":"in_progress","conclusion":null`
		absent    = "absent"
		forbidden = "forbidden"
		throttled = "throttled"
	)
	always := func(state string) func(int) string { return func(int) string { return state } }
	rollupOf := func(contexts string) string {
		return `{"data":{"repository":{"nameWithOwner":"Fixture/repo","object":{"oid":"` + mergeHead + `","statusCheckRollup":` + contexts + `}}}`
	}
	const statusContext = `{"__typename":"StatusContext"}`
	// GitHub withholds check-run nodes from a token without Checks access.
	nodesRefused := rollupOf(`{"contexts":{"totalCount":2,"pageInfo":{"hasNextPage":false,"endCursor":"c"},"nodes":[null,`+statusContext+`]}}`) +
		`,"errors":[{"type":"FORBIDDEN","path":["repository","object","statusCheckRollup","contexts","nodes",0]}]}`
	statusOnly := rollupOf(`{"contexts":{"totalCount":2,"pageInfo":{"hasNextPage":false,"endCursor":"c"},"nodes":[`+statusContext+`,`+statusContext+`]}}`) + `}`
	bugbotInRollup := rollupOf(`{"contexts":{"totalCount":1,"pageInfo":{"hasNextPage":false,"endCursor":"c"},"nodes":[{"__typename":"CheckRun","id":"check","name":"Cursor Bugbot","status":"COMPLETED","conclusion":"SUCCESS","checkSuite":{"app":{"id":"app","slug":"cursor"},"commit":{"oid":"`+mergeHead+`"}}}]}}`) + `}`
	nodesBesideFailure := rollupOf(`{"contexts":{"totalCount":2,"pageInfo":{"hasNextPage":false,"endCursor":"c"},"nodes":[null,{"__typename":"CheckRun","id":"check","name":"Cursor Bugbot","status":"COMPLETED","conclusion":"FAILURE","checkSuite":{"app":{"id":"app","slug":"cursor"},"commit":{"oid":"`+mergeHead+`"}}}]}}`) +
		`,"errors":[{"type":"FORBIDDEN","path":["repository","object","statusCheckRollup","contexts","nodes",0]}]}`
	for _, tc := range []struct {
		name              string
		private, readable bool
		window            bool
		rollup            string                 // the read token's rollup reply, when not the default refusal
		rollupStatus      int                    // the rollup's HTTP status, when not 200
		rollupThrottled   bool                   // adds Retry-After to the rollup reply
		review            bool                   // Bugbot's pinned no-new-issues review is visible
		ordinary          bool                   // an immediate merge, not when ready
		reviewsFail       bool                   // the reviews read fails in transport
		recheckDeadline   bool                   // the final pull request recheck waits until the read deadline
		mode              approval.MergeEvidence // review only: the evidence review must choose
		bugbot            func(n int) string     // by write-token check-run read, from 1
		want, reason      string
		refused           string
		diag              string // review's Bugbot diagnostic
	}{
		{name: "refused check-run nodes defer", private: true, rollup: nodesRefused, bugbot: always(success), want: "executed",
			diag: "bugbot_evidence=write_token_check_runs rollup=nodes_refused"},
		{name: "refused check-run nodes with a review defer", private: true, rollup: nodesRefused, review: true, bugbot: always(success), want: "executed",
			diag: "bugbot_evidence=write_token_check_runs rollup=nodes_refused"},
		{name: "status contexts only defer", private: true, rollup: statusOnly, bugbot: always(success), want: "executed",
			diag: "bugbot_evidence=write_token_check_runs rollup=absent"},
		{name: "absent rollup defers", private: true, rollup: rollupOf("null") + "}", bugbot: always(success), want: "executed",
			diag: "bugbot_evidence=write_token_check_runs rollup=absent"},
		{name: "omitted rollup defers", private: true, rollup: `{"data":{"repository":{"nameWithOwner":"Fixture/repo","object":{"oid":"` + mergeHead + `"}}}}`, bugbot: always(success), want: "executed",
			diag: "bugbot_evidence=write_token_check_runs rollup=absent"},
		{name: "unrecognised rollup 404 is not deferred", private: true, rollup: `{"message":"Not Found"}`, rollupStatus: 404, refused: approval.BugbotResultNotReadable,
			diag: "bugbot_evidence=none rollup=unrecognised_reply"},
		{name: "Bugbot in the rollup", private: true, rollup: bugbotInRollup, mode: approval.MergeEvidenceBugbotRollup,
			diag: "bugbot_evidence=rollup rollup=complete"},
		{name: "passing review", private: true, review: true, mode: approval.MergeEvidenceBugbotReview,
			diag: "bugbot_evidence=review rollup=forbidden"},
		{name: "rollup 429 is not deferred", private: true, rollup: `{"message":"rate limited"}`, rollupStatus: 429, refused: "unavailable",
			diag: "bugbot_evidence=none rollup=unavailable"},
		{name: "throttled rollup 403 is not deferred", private: true, rollup: `{"message":"Resource not accessible by personal access token"}`, rollupStatus: 403, rollupThrottled: true, refused: "unavailable",
			diag: "bugbot_evidence=none rollup=unavailable"},
		{name: "public refused nodes unchanged", rollup: nodesRefused, refused: approval.BugbotResultNotReadable,
			diag: "bugbot_evidence=none rollup=nodes_refused"},
		{name: "ordinary merge unchanged", private: true, ordinary: true, rollup: nodesRefused, mode: approval.MergeEvidenceWorkflowRuns},
		{name: "withheld nodes beside a failed Bugbot run use the rollup", private: true, rollup: nodesBesideFailure, mode: approval.MergeEvidenceBugbotRollup,
			diag: "bugbot_evidence=rollup rollup=complete"},
		{name: "a 200 reply that is not GraphQL is not deferred", private: true, rollup: `{"message":"upstream unavailable"}`, refused: approval.BugbotResultNotReadable,
			diag: "bugbot_evidence=none rollup=unrecognised_reply"},
		{name: "a reviews transport error is not deferred", private: true, rollup: rollupOf("null") + "}", reviewsFail: true, refused: approval.BugbotResultNotReadable,
			diag: "bugbot_evidence=none rollup=absent"},
		{name: "a deadline during the recheck is not deferred", private: true, rollup: rollupOf("null") + "}", recheckDeadline: true, refused: approval.BugbotResultNotReadable,
			diag: "bugbot_evidence=none rollup=absent"},
		{name: "success on approval", private: true, bugbot: always(success), want: "executed"},
		{name: "neutral stops", private: true, bugbot: always(neutral), want: "blocked", reason: approval.BugbotNotSuccessful},
		{name: "failure stops", private: true, bugbot: always(failure), want: "blocked", reason: approval.BugbotNotSuccessful},
		{name: "pending keeps polling", private: true, bugbot: func(n int) string {
			if n == 1 {
				return pending
			}
			return success
		}, want: "executed"},
		{name: "throttled write-token read keeps polling", private: true, bugbot: func(n int) string {
			if n == 1 {
				return throttled
			}
			return success
		}, want: "executed"},
		{name: "absent until the deadline", private: true, bugbot: always(absent), want: "expired", reason: "deadline_passed"},
		{name: "pending at final reads returns to polling", private: true, bugbot: func(n int) string {
			if n == 2 || n == 3 {
				return pending
			}
			return success
		}, want: "executed"},
		{name: "neutral at final reads stops", private: true, bugbot: func(n int) string {
			if n == 1 {
				return success
			}
			return neutral
		}, want: "blocked", reason: approval.BugbotNotSuccessful},
		{name: "window start", private: true, window: true, bugbot: always(success), want: "executed"},
		{name: "write token without check runs", private: true, bugbot: always(forbidden), want: "blocked", reason: "gates_blocked"},
		{name: "public repository unchanged", readable: true, bugbot: always(success), want: "executed"},
		{name: "unverified private repository unchanged", bugbot: always(success), refused: approval.BugbotResultNotReadable},
		{name: "throttled rollup is not deferred", private: true, rollup: `{"errors":[{"type":"RATE_LIMITED"}],"data":null}`, bugbot: always(success), refused: approval.BugbotResultNotReadable},
		{name: "partial rollup is not deferred", private: true, rollup: `{"data":{"repository":{"nameWithOwner":"Fixture/repo","object":{"oid":"` + mergeHead + `","statusCheckRollup":{"contexts":{"totalCount":1001,"pageInfo":{"hasNextPage":true,"endCursor":"more"},"nodes":[]}}}}}}`,
			bugbot: always(success), refused: approval.BugbotResultNotReadable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := options(t).StateDir
			seedFastVault(t, dir)
			synctest.Run(func() {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var puts, writeChecks, writeOther, readChecks, writeRollups, graphPulls atomic.Int32
				var polling atomic.Bool
				const permission = `{"message":"Resource not accessible by personal access token"}`
				base := new(gitProviderFixture).transport(t)
				providers, err := actionexec.New(actionexec.Settings{GitHub: &actionexec.GitHubSettings{Origin: "https://github.fixture.test", UserID: 123}}, dir, time.Now, func([]string) http.RoundTripper {
					return transportFunc(func(req *http.Request) (*http.Response, error) {
						write := req.Header.Get("Authorization") == "Bearer "+mergeWrite
						path := req.Method + " " + req.URL.Path
						if write && polling.Load() && path != "GET /repos/Fixture/repo/commits/"+mergeHead+"/check-runs" && path != "PUT /repos/Fixture/repo/pulls/1/merge" {
							writeOther.Add(1)
						}
						switch path {
						case "GET /repos/Fixture/repo/pulls/1":
							return fixtureTransportAnswer(200, `{"number":1,"state":"open","merged":false,"mergeable":true,"mergeable_state":"clean","base":{"ref":"main","sha":"`+mergeSHA+
								`","repo":{"id":456,"full_name":"Fixture/repo","private":`+map[bool]string{true: "true", false: "false"}[tc.private]+`}},"head":{"sha":"`+mergeHead+`"}}`)
						case "POST /graphql":
							var payload struct{ Query string }
							must(t, json.NewDecoder(req.Body).Decode(&payload))
							req.Body.Close()
							if strings.HasPrefix(payload.Query, "query BeaconBugbotRollup(") {
								if write {
									writeRollups.Add(1)
								}
								if tc.rollup != "" {
									res, err := fixtureTransportAnswer(cmp.Or(tc.rollupStatus, 200), tc.rollup)
									if tc.rollupThrottled {
										res.Header.Set("Retry-After", "60")
									}
									return res, err
								}
								return fixtureTransportAnswer(200, `{"data":{"repository":{"nameWithOwner":"Fixture/repo","object":{"oid":"`+mergeHead+`","statusCheckRollup":null}}},"errors":[{"type":"FORBIDDEN"}]}`)
							}
							if !write && tc.recheckDeadline && graphPulls.Add(1) == 2 {
								<-req.Context().Done()
								return nil, req.Context().Err()
							}
							return fixtureTransportAnswer(200, fixtureMergeGraph(mergeHead, "CLEAN"))
						case "GET /repos/Fixture/repo/pulls/1/reviews":
							if tc.reviewsFail {
								return nil, errors.New("connection reset")
							}
							if tc.review {
								return fixtureTransportAnswer(200, `[{"id":1,"state":"COMMENTED","commit_id":"`+mergeHead+`","user":{"id":2,"type":"Bot","login":"cursor[bot]"},"body":"<!-- BUGBOT_REVIEW -->\n✅ Bugbot reviewed your changes and found no new issues!\n"}]`)
							}
						case "GET /repos/Fixture/repo/commits/" + mergeHead + "/check-runs":
							if !write {
								readChecks.Add(1)
								if !tc.readable {
									return fixtureTransportAnswer(403, permission)
								}
								return fixtureTransportAnswer(200, fixtureMergeChecks(success, fixtureCheckPassed))
							}
							switch state := tc.bugbot(int(writeChecks.Add(1))); state {
							case forbidden:
								return fixtureTransportAnswer(403, permission)
							case throttled:
								res, err := fixtureTransportAnswer(403, permission)
								res.Header.Set("Retry-After", "60")
								return res, err
							case absent:
								return fixtureTransportAnswer(200, `{"total_count":1,"check_runs":[{"id":2,"name":"build","head_sha":"`+mergeHead+`",`+fixtureCheckPassed+`,"app":{"id":3,"slug":"github-actions"}}]}`)
							default:
								return fixtureTransportAnswer(200, fixtureMergeChecks(state, fixtureCheckPassed))
							}
						case "GET /repos/Fixture/repo/actions/runs":
							if write {
								t.Error("the write token read Actions runs")
							}
							return fixtureTransportAnswer(200, `{"total_count":1,"workflow_runs":[{"id":20,"workflow_id":2,"run_number":1,"run_attempt":1,"run_started_at":"2026-12-01T00:00:00Z","head_sha":"`+mergeHead+`","status":"completed","conclusion":"success"}]}`)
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
				if tc.mode != approval.MergeEvidenceBugbotReview {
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
				if tc.ordinary {
					delete(r.Params, "when_ready")
					delete(r.Params, "deadline")
				}
				d := newDispatcher(ctx, j, time.Now, providers.Handlers())
				peer := approval.PeerLabel{}
				if tc.window {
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
				rctx, timing := approval.WithReviewTiming(ctx)
				plan, err := d.handlers[approval.Merge].Resolve(rctx, p)
				line := timing.Line(err == nil)
				if tc.diag != "" && !strings.HasSuffix(line, " "+tc.diag) || tc.ordinary && strings.Contains(line, "bugbot_evidence=") {
					t.Fatalf("review diagnostic %q, want %q", line, tc.diag)
				}
				if tc.refused != "" {
					var refused approval.Refusal
					if !errors.As(err, &refused) || refused.Code != tc.refused || writeChecks.Load() != 0 {
						t.Fatalf("review should refuse with %s and no write-token read, got %v", tc.refused, err)
					}
					return
				}
				must(t, err)
				if writeChecks.Load() != 0 || readChecks.Load() == 0 {
					t.Fatal("review must read only with the unattended token")
				}
				if tc.mode != "" {
					if plan.MergeEvidence != tc.mode {
						t.Fatalf("review chose %q, want %q", plan.MergeEvidence, tc.mode)
					}
					return
				}
				wantMode := approval.MergeEvidenceWriteTokenCheckRuns
				if tc.readable {
					wantMode = ""
				}
				if plan.MergeEvidence != wantMode {
					t.Fatalf("review chose %q, want %q", plan.MergeEvidence, wantMode)
				}
				if !tc.readable {
					if text, _ := plan.Facts["Bugbot evidence"].(string); !strings.Contains(text, "checked with the write token when the merge is started") {
						t.Fatal("review did not say Bugbot is checked with the write token", plan.Facts)
					}
					if plan.Facts["Bugbot check gate"] != "pending · "+actionexec.BugbotCheckWriteToken || plan.Facts["Gate verdict"] != "waiting" {
						t.Fatal("review did not show the deferred gate", plan.Facts)
					}
				}
				polling.Store(true)
				if tc.window {
					must(t, d.windowDispatch(p.ID))
				} else {
					f, err := plan.Freeze(p, "")
					must(t, err)
					must(t, d.submit([]approval.Frozen{f}, []byte("fixture"), nil, key, nil))
				}
				synctest.Wait()
				first, _, err := j.Get(p.ID, time.Now())
				must(t, err)
				if tc.name == "pending keeps polling" || tc.name == "absent until the deadline" || tc.name == "throttled write-token read keeps polling" || tc.name == "pending at final reads returns to polling" {
					if first.Status != "waiting" || puts.Load() != 0 || !tc.readable && !approval.WaitingOnWriteTokenBugbot(first) {
						t.Fatalf("pending Bugbot should keep waiting: %s %v", first.Status, first.GateReasons)
					}
				}
				time.Sleep(15 * time.Minute)
				synctest.Wait()
				must(t, d.wait())
				v, _, err := j.Get(p.ID, time.Now())
				must(t, err)
				if v.Status != tc.want || v.MergeReason != tc.reason || (puts.Load() == 1) != (tc.want == "executed") || puts.Load() > 1 || len(d.mergeSlots) != 0 {
					t.Fatalf("got %s (%s), gates %v, %d writes, %d parked", v.Status, v.MergeReason, v.GateReasons, puts.Load(), len(d.mergeSlots))
				}
				if tc.reason == approval.BugbotNotSuccessful && v.GateReasons[3] != "bugbot_check_not_successful" {
					t.Fatal("the stop did not keep the Bugbot gate", v.GateReasons)
				}
				if v.Frozen == nil || v.Frozen.MergeEvidence != wantMode || tc.window && v.WindowSequence == 0 {
					t.Fatal("the approval lost its frozen evidence or window", v.Frozen)
				}
				if writeRollups.Load() != 0 {
					t.Fatal("write-token evidence fell back to the rollup")
				}
				if tc.readable && writeChecks.Load() != 2 {
					t.Fatalf("a public repository used the write token outside final reads: %d", writeChecks.Load())
				}
				if tc.want == "expired" && writeOther.Load() != 0 {
					t.Fatal("polling used the write token for something other than check runs")
				}
				assertCredentialNotOnDisk(t, dir)
			})
		})
	}
}
