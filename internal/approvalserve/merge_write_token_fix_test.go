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

const (
	bugbotSuccess = `"status":"completed","conclusion":"success"`
	bugbotNeutral = `"status":"completed","conclusion":"neutral"`
	bugbotPending = `"status":"in_progress","conclusion":null`
)

// writeTokenWait is a private repository whose read token cannot read check
// runs or the Bugbot rollup. Each field is read by the fake GitHub per request.
type writeTokenWait struct {
	puts, writeChecks atomic.Int32
	bugbot            func(n int32) string // answer to the nth write-token check-run read
	blocked           func() bool          // GitHub reports the pull request blocked
	ciPending         atomic.Bool
	reviewsMissing    atomic.Bool
	polling           atomic.Bool
	onReadPull        func()
	beforeSubmit      func(*approval.Journal, approval.Proposal)
	rollup            string
	rollupStatus      int                    // HTTP status of the rollup reply; 200 if zero
	bugbotReview      bool                   // a pinned no-new-issues review from the Bugbot app
	readBugbot        atomic.Pointer[string] // once set, the read token reads check runs with this Bugbot result
	recheckMissing    atomic.Bool            // the second pull request GraphQL read in a poll returns 404
	statusesMissing   atomic.Bool
	changesRequested  atomic.Bool
	holdWrite         func(n int32) // runs before the nth write-token check-run reply
	writeRequests     atomic.Int32
	pagedWrite        bool         // write-token check runs come in two pages
	writePageTwo      atomic.Int32 // write-token requests for page 2
	graphPulls        atomic.Int32
}

func (f *writeTokenWait) transport(t *testing.T) func([]string) http.RoundTripper {
	base := new(gitProviderFixture).transport(t)
	return func([]string) http.RoundTripper {
		return transportFunc(func(req *http.Request) (*http.Response, error) {
			write := req.Header.Get("Authorization") == "Bearer "+mergeWrite
			if write {
				f.writeRequests.Add(1)
			}
			state := "clean"
			if f.blocked != nil && f.blocked() {
				state = "blocked"
			}
			switch req.Method + " " + req.URL.Path {
			case "GET /repos/Fixture/repo/pulls/1":
				if !write && f.polling.Load() && f.onReadPull != nil {
					f.onReadPull()
				}
				return fixtureTransportAnswer(200, `{"number":1,"state":"open","merged":false,"mergeable":true,"mergeable_state":"`+state+`","base":{"ref":"main","sha":"`+mergeSHA+
					`","repo":{"id":456,"full_name":"Fixture/repo","private":true}},"head":{"sha":"`+mergeHead+`"}}`)
			case "POST /graphql":
				var payload struct{ Query string }
				must(t, json.NewDecoder(req.Body).Decode(&payload))
				req.Body.Close()
				if strings.HasPrefix(payload.Query, "query BeaconBugbotRollup(") {
					if write {
						t.Error("write-token evidence read the rollup")
					}
					if f.rollup != "" {
						return fixtureTransportAnswer(max(f.rollupStatus, 200), f.rollup)
					}
					return fixtureTransportAnswer(200, `{"data":{"repository":{"nameWithOwner":"Fixture/repo","object":{"oid":"`+mergeHead+`","statusCheckRollup":null}}},"errors":[{"type":"FORBIDDEN"}]}`)
				}
				if !write && f.recheckMissing.Load() && f.graphPulls.Add(1)%2 == 0 {
					return fixtureTransportAnswer(404, `{"message":"Not Found"}`)
				}
				return fixtureTransportAnswer(200, fixtureMergeGraph(mergeHead, strings.ToUpper(state)))
			case "GET /repos/Fixture/repo/pulls/1/reviews":
				if f.reviewsMissing.Load() && f.polling.Load() {
					return fixtureTransportAnswer(404, `{"message":"Not Found"}`)
				}
				if f.changesRequested.Load() && f.polling.Load() {
					return fixtureTransportAnswer(200, `[{"id":1,"user":{"id":4567},"state":"CHANGES_REQUESTED"}]`)
				}
				if f.bugbotReview {
					return fixtureTransportAnswer(200, `[{"id":1,"state":"COMMENTED","commit_id":"`+mergeHead+`","user":{"id":2,"type":"Bot","login":"cursor[bot]"},"body":"<!-- BUGBOT_REVIEW -->\n✅ Bugbot reviewed your changes and found no new issues!\n"}]`)
				}
			case "GET /repos/Fixture/repo/commits/" + mergeHead + "/check-runs":
				if !write {
					if bugbot := f.readBugbot.Load(); bugbot != nil {
						return fixtureTransportAnswer(200, fixtureMergeChecks(*bugbot, fixtureCheckPassed))
					}
					return fixtureTransportAnswer(403, `{"message":"Resource not accessible by personal access token"}`)
				}
				if f.pagedWrite && req.URL.Query().Get("page") == "2" {
					f.writePageTwo.Add(1)
					return fixtureTransportAnswer(200, `{"total_count":2,"check_runs":[{"id":2,"name":"build","head_sha":"`+mergeHead+`",`+fixtureCheckPassed+`,"app":{"id":3,"slug":"github-actions"}}]}`)
				}
				n := f.writeChecks.Add(1)
				if f.holdWrite != nil {
					f.holdWrite(n)
				}
				if message, ok := strings.CutPrefix(f.bugbot(n), "403:"); ok {
					return fixtureTransportAnswer(403, `{"message":"`+message+`"}`)
				}
				if f.pagedWrite {
					return fixtureTransportAnswer(200, `{"total_count":2,"check_runs":[{"id":1,"name":"Cursor Bugbot","head_sha":"`+mergeHead+`",`+f.bugbot(n)+`,"app":{"id":2,"slug":"cursor"}}]}`)
				}
				return fixtureTransportAnswer(200, fixtureMergeChecks(f.bugbot(n), fixtureCheckPassed))
			case "GET /repos/Fixture/repo/actions/runs":
				status, conclusion := "completed", "success"
				if f.ciPending.Load() {
					status, conclusion = "in_progress", ""
				}
				return fixtureTransportAnswer(200, `{"total_count":1,"workflow_runs":[{"id":20,"workflow_id":2,"run_number":1,"run_attempt":1,"run_started_at":"2026-12-01T00:00:00Z","head_sha":"`+mergeHead+`","status":"`+status+`","conclusion":"`+conclusion+`"}]}`)
			case "GET /repos/Fixture/repo/commits/" + mergeHead + "/status":
				if f.statusesMissing.Load() && f.polling.Load() {
					return fixtureTransportAnswer(404, `{"message":"Not Found"}`)
				}
				return fixtureTransportAnswer(200, `{"total_count":0,"statuses":[],"sha":"`+mergeHead+`"}`)
			case "PUT /repos/Fixture/repo/pulls/1/merge":
				f.puts.Add(1)
				req.Body.Close()
				if !write {
					t.Error("merged without the write token")
				}
				return fixtureTransportAnswer(200, `{"merged":true,"sha":"`+mergeSHA+`"}`)
			}
			return base.RoundTrip(req)
		})
	}
}

// start reviews and approves one wait, returning the journal, dispatcher and proposal.
func (f *writeTokenWait) start(t *testing.T, ctx context.Context, dir string) (*approval.Journal, *dispatcher, approval.Proposal, error) {
	providers, err := actionexec.New(actionexec.Settings{GitHub: &actionexec.GitHubSettings{Origin: "https://github.fixture.test", UserID: 123}}, dir, time.Now, f.transport(t))
	must(t, err)
	j, err := approval.OpenJournal(dir, time.Now(), "")
	must(t, err)
	t.Cleanup(func() { j.Close() })
	j.SetSignalRecordActions([]approval.Action{approval.MergeWhenReadyRecords})
	key := make([]byte, 32)
	for slot, value := range map[string]string{"github-read": mergeRead, "github-write": mergeWrite} {
		token, err := keychain.FromString(value)
		must(t, err)
		must(t, providers.SaveSlot(ctx, slot, token, key))
		token.Clear()
	}
	r := approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: deferredParams()}
	r.Params["deadline"] = time.Now().UTC().Add(12 * time.Minute).Format(time.RFC3339)
	d := newDispatcher(ctx, j, time.Now, providers.Handlers())
	p, err := j.Add(r, approval.PeerLabel{}, time.Now())
	must(t, err)
	plan, err := d.handlers[approval.Merge].Resolve(ctx, p)
	if err != nil {
		return j, d, p, err
	}
	if plan.MergeEvidence != approval.MergeEvidenceWriteTokenCheckRuns {
		t.Fatalf("review chose %q", plan.MergeEvidence)
	}
	if f.beforeSubmit != nil {
		f.beforeSubmit(j, p)
	}
	f.polling.Store(true)
	frozen, err := plan.Freeze(p, "")
	must(t, err)
	must(t, d.submit([]approval.Frozen{frozen}, []byte("fixture"), nil, key, nil))
	return j, d, p, nil
}

func TestWriteTokenWaitFindings(t *testing.T) {
	t.Run("pending Bugbot while GitHub reports blocked keeps polling and is shown", func(t *testing.T) {
		dir := options(t).StateDir
		seedFastVault(t, dir)
		synctest.Run(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &writeTokenWait{}
			var pendAfter atomic.Int32 // write reads after this one see Bugbot pending
			f.bugbot = func(n int32) string {
				if after := pendAfter.Load(); after > 0 && n > after {
					return bugbotPending
				}
				return bugbotSuccess
			}
			f.blocked = func() bool { after := pendAfter.Load(); return after > 0 && f.writeChecks.Load() >= after }
			f.ciPending.Store(true)
			j, d, p, err := f.start(t, ctx, dir)
			must(t, err)
			synctest.Wait()
			v, _, err := j.Get(p.ID, time.Now())
			must(t, err)
			if v.Status != "waiting" || v.GateReasons[3] != "bugbot_check_successful" {
				t.Fatalf("expected a saved Bugbot success while CI runs: %s %v", v.Status, v.GateReasons)
			}
			// The next poll is ready; Bugbot then restarts and GitHub reports the PR blocked.
			pendAfter.Store(f.writeChecks.Load() + 1)
			f.ciPending.Store(false)
			time.Sleep(3 * time.Minute)
			synctest.Wait()
			v, _, err = j.Get(p.ID, time.Now())
			must(t, err)
			if v.Status != "waiting" || v.GateReasons[3] != "bugbot_check_pending" || !approval.WaitingOnWriteTokenBugbot(v) || f.puts.Load() != 0 {
				t.Fatalf("final pending Bugbot should be saved and keep polling: %s (%s) %v, %d writes", v.Status, v.MergeReason, v.GateReasons, f.puts.Load())
			}
			pendAfter.Store(0)
			time.Sleep(15 * time.Minute)
			synctest.Wait()
			must(t, d.wait())
			v, _, err = j.Get(p.ID, time.Now())
			must(t, err)
			if v.Status != "executed" || f.puts.Load() != 1 {
				t.Fatalf("expected one merge once Bugbot passed and the PR was clean: %s (%s), %d writes", v.Status, v.MergeReason, f.puts.Load())
			}
		})
	})

	t.Run("an unavailable gate keeps the verified Bugbot failure", func(t *testing.T) {
		dir := options(t).StateDir
		seedFastVault(t, dir)
		synctest.Run(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &writeTokenWait{bugbot: func(int32) string { return bugbotNeutral }}
			f.reviewsMissing.Store(true)
			j, d, p, err := f.start(t, ctx, dir)
			must(t, err)
			synctest.Wait()
			must(t, d.wait())
			v, _, err := j.Get(p.ID, time.Now())
			must(t, err)
			if v.Status != "blocked" || v.MergeReason != approval.BugbotNotSuccessful || v.GateReasons[3] != "bugbot_check_not_successful" ||
				v.GateReasons[2] != "not_evaluated" || !v.GateReasons.Valid() || f.puts.Load() != 0 {
				t.Fatalf("stop lost the verified Bugbot gate: %s (%s) %v", v.Status, v.MergeReason, v.GateReasons)
			}
		})
	})

	t.Run("cancelling during unattended reads prevents the write-token read", func(t *testing.T) {
		dir := options(t).StateDir
		seedFastVault(t, dir)
		synctest.Run(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &writeTokenWait{bugbot: func(int32) string { return bugbotSuccess }}
			var cancelled atomic.Bool
			f.beforeSubmit = func(j *approval.Journal, p approval.Proposal) {
				f.onReadPull = func() {
					if cancelled.CompareAndSwap(false, true) {
						must(t, j.Decline(p.ID, "", time.Now())) // while the unattended reads are in flight
					}
				}
			}
			j, d, p, err := f.start(t, ctx, dir)
			must(t, err)
			synctest.Wait()
			must(t, d.wait())
			v, _, err := j.Get(p.ID, time.Now())
			must(t, err)
			if !cancelled.Load() || v.Status == "waiting" || f.writeChecks.Load() != 0 || f.puts.Load() != 0 {
				t.Fatalf("a cancelled wait used the write token: %s, %d check-run reads, %d writes", v.Status, f.writeChecks.Load(), f.puts.Load())
			}
		})
	})

	// Amended DEC-90: after the read token's check-runs 403, an absent rollup
	// defers whether or not its absence was explicit.
	t.Run("an omitted rollup is deferred", func(t *testing.T) {
		dir := options(t).StateDir
		seedFastVault(t, dir)
		synctest.Run(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &writeTokenWait{bugbot: func(int32) string { return bugbotSuccess },
				rollup: `{"data":{"repository":{"nameWithOwner":"Fixture/repo","object":{"oid":"` + mergeHead + `"}}}}`}
			j, d, p, err := f.start(t, ctx, dir) // start requires write-token evidence
			must(t, err)
			time.Sleep(15 * time.Minute)
			synctest.Wait()
			must(t, d.wait())
			v, _, err := j.Get(p.ID, time.Now())
			must(t, err)
			if v.Status != "executed" || f.puts.Load() != 1 || f.writeChecks.Load() == 0 {
				t.Fatalf("the deferred wait did not merge once on the write token's read: %s (%s), %d writes", v.Status, v.MergeReason, f.puts.Load())
			}
		})
	})

	t.Run("cancelling during final reads stops the write-token reads", func(t *testing.T) {
		dir := options(t).StateDir
		seedFastVault(t, dir)
		synctest.Run(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			hold, release := make(chan struct{}), make(chan struct{})
			f := &writeTokenWait{bugbot: func(int32) string { return bugbotSuccess }}
			f.holdWrite = func(n int32) {
				if n == 2 { // the first final read, after a ready poll
					close(hold)
					<-release
				}
			}
			j, d, p, err := f.start(t, ctx, dir)
			must(t, err)
			synctest.Wait()
			select {
			case <-hold:
			default:
				t.Fatal("final reads did not start")
			}
			must(t, j.Decline(p.ID, "", time.Now()))
			synctest.Wait()
			before := f.writeRequests.Load()
			close(release)
			synctest.Wait()
			must(t, d.wait())
			v, _, err := j.Get(p.ID, time.Now())
			must(t, err)
			if v.Status == "waiting" || f.puts.Load() != 0 || f.writeRequests.Load() != before {
				t.Fatalf("final reads went on with the write token after the grant ended: %s, %d more requests, %d writes",
					v.Status, f.writeRequests.Load()-before, f.puts.Load())
			}
		})
	})

	t.Run("a decline cancels final reads before the grant watcher runs", func(t *testing.T) {
		dir := options(t).StateDir
		seedFastVault(t, dir)
		synctest.Run(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			hold, release, unwatch := make(chan struct{}), make(chan struct{}), make(chan struct{})
			f := &writeTokenWait{bugbot: func(int32) string { return bugbotSuccess }}
			f.holdWrite = func(n int32) {
				if n == 2 { // the first final read, after a ready poll
					close(hold)
					<-release
				}
			}
			j, d, p, err := f.start(t, ctx, dir)
			must(t, err)
			synctest.Wait()
			select {
			case <-hold:
			default:
				t.Fatal("final reads did not start")
			}
			d.grantWatched = func() { <-unwatch } // the watcher cannot react to the decline
			must(t, j.Decline(p.ID, "", time.Now()))
			before := f.writeRequests.Load()
			close(release)
			synctest.Wait()
			after := f.writeRequests.Load()
			close(unwatch)
			synctest.Wait()
			must(t, d.wait())
			if after != before || f.puts.Load() != 0 {
				t.Fatalf("final reads started %d more write-token requests after the decline committed", after-before)
			}
		})
	})

	t.Run("a decline stops a poll before its next write-token page", func(t *testing.T) {
		dir := options(t).StateDir
		seedFastVault(t, dir)
		synctest.Run(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			hold, release, unwatch := make(chan struct{}), make(chan struct{}), make(chan struct{})
			f := &writeTokenWait{bugbot: func(int32) string { return bugbotSuccess }, pagedWrite: true}
			f.holdWrite = func(n int32) {
				if n == 1 { // the first poll's first page
					close(hold)
					<-release
				}
			}
			j, d, p, err := f.start(t, ctx, dir)
			must(t, err)
			synctest.Wait()
			select {
			case <-hold:
			default:
				t.Fatal("the poll did not read check runs with the write token")
			}
			d.grantWatched = func() { <-unwatch } // the watcher cannot react to the decline
			must(t, j.Decline(p.ID, "", time.Now()))
			close(release)
			synctest.Wait()
			pageTwo := f.writePageTwo.Load()
			close(unwatch)
			synctest.Wait()
			must(t, d.wait())
			if pageTwo != 0 || f.writeChecks.Load() != 1 || f.puts.Load() != 0 {
				t.Fatalf("the poll went on after the decline committed: %d page-2 requests, %d first pages", pageTwo, f.writeChecks.Load())
			}
		})
	})

	for _, tc := range []struct {
		name, message string
		final         bool
	}{
		{"poll, personal-token refusal", "Resource not accessible by personal access token", false},
		{"poll, other permission refusal", "Resource not accessible by integration", false},
		{"final read, personal-token refusal", "Resource not accessible by personal access token", true},
		{"final read, other permission refusal", "Forbidden", true},
	} {
		t.Run("a write token without check runs stops with the Bugbot gate: "+tc.name, func(t *testing.T) {
			dir := options(t).StateDir
			seedFastVault(t, dir)
			synctest.Run(func() {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				f := &writeTokenWait{bugbot: func(n int32) string {
					if tc.final && n == 1 {
						return bugbotSuccess // the poll is ready; the final read is refused
					}
					return "403:" + tc.message
				}}
				j, d, p, err := f.start(t, ctx, dir)
				must(t, err)
				synctest.Wait()
				must(t, d.wait())
				v, _, err := j.Get(p.ID, time.Now())
				must(t, err)
				if v.Status != "blocked" || v.MergeReason != "gates_blocked" || v.GateReasons[3] != approval.BugbotResultNotReadable ||
					!v.GateReasons.Valid() || f.puts.Load() != 0 || tc.final != (f.writeChecks.Load() == 2) {
					t.Fatalf("got %s (%s) %v after %d write-token reads", v.Status, v.MergeReason, v.GateReasons, f.writeChecks.Load())
				}
			})
		})
	}

	t.Run("a write token without check runs stops even with another gate unavailable", func(t *testing.T) {
		dir := options(t).StateDir
		seedFastVault(t, dir)
		synctest.Run(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &writeTokenWait{bugbot: func(int32) string { return "403:Forbidden" }}
			f.reviewsMissing.Store(true)
			j, d, p, err := f.start(t, ctx, dir)
			must(t, err)
			synctest.Wait()
			must(t, d.wait())
			v, _, err := j.Get(p.ID, time.Now())
			must(t, err)
			if v.Status != "blocked" || v.MergeReason != "gates_blocked" || v.GateReasons[3] != approval.BugbotResultNotReadable ||
				v.GateReasons[2] != "not_evaluated" || !v.GateReasons.Valid() || f.writeChecks.Load() != 1 || f.puts.Load() != 0 {
				t.Fatalf("got %s (%s) %v after %d write-token reads", v.Status, v.MergeReason, v.GateReasons, f.writeChecks.Load())
			}
		})
	})

	t.Run("an unattended Bugbot failure cannot stop the wait", func(t *testing.T) {
		dir := options(t).StateDir
		seedFastVault(t, dir)
		synctest.Run(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &writeTokenWait{bugbot: func(int32) string { return bugbotSuccess }}
			f.beforeSubmit = func(*approval.Journal, approval.Proposal) {
				neutral := bugbotNeutral
				f.readBugbot.Store(&neutral) // the read token can now read check runs
				f.recheckMissing.Store(true)
			}
			j, _, p, err := f.start(t, ctx, dir)
			must(t, err)
			synctest.Wait()
			v, _, err := j.Get(p.ID, time.Now())
			must(t, err)
			if v.Status != "waiting" || v.MergeReason != "" || f.writeChecks.Load() != 0 {
				t.Fatalf("unattended evidence stopped the wait: %s (%s) %v", v.Status, v.MergeReason, v.GateReasons)
			}
			cancel()
		})
	})

	t.Run("another stop keeps the verified Bugbot failure", func(t *testing.T) {
		dir := options(t).StateDir
		seedFastVault(t, dir)
		synctest.Run(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &writeTokenWait{bugbot: func(int32) string { return bugbotNeutral }}
			f.changesRequested.Store(true)
			f.statusesMissing.Store(true)
			j, d, p, err := f.start(t, ctx, dir)
			must(t, err)
			synctest.Wait()
			must(t, d.wait())
			v, _, err := j.Get(p.ID, time.Now())
			must(t, err)
			if v.Status != "blocked" || v.MergeReason != "changes_requested" || v.GateReasons[3] != "bugbot_check_not_successful" ||
				v.GateReasons[2] != "changes_requested" || v.GateReasons[1] != "not_evaluated" || !v.GateReasons.Valid() {
				t.Fatalf("the stop dropped the verified Bugbot gate: %s (%s) %v", v.Status, v.MergeReason, v.GateReasons)
			}
		})
	})

	t.Run("an unrecognised rollup 403 is not deferred", func(t *testing.T) {
		dir := options(t).StateDir
		seedFastVault(t, dir)
		synctest.Run(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &writeTokenWait{bugbot: func(int32) string { return bugbotSuccess },
				rollup: `{"message":"You have exceeded a secondary rate limit."}`, rollupStatus: 403}
			_, _, _, err := f.start(t, ctx, dir)
			var refused approval.Refusal
			if !errors.As(err, &refused) || refused.Code != approval.BugbotResultNotReadable || f.writeChecks.Load() != 0 {
				t.Fatalf("an unrecognised 403 selected write-token evidence: %v", err)
			}
		})
	})

	t.Run("a refused rollup with omitted data still allows the pinned review", func(t *testing.T) {
		dir := options(t).StateDir
		seedFastVault(t, dir)
		synctest.Run(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := &writeTokenWait{bugbot: func(int32) string { return bugbotSuccess }, bugbotReview: true,
				rollup: `{"errors":[{"type":"FORBIDDEN"}]}`}
			_, _, _, err := f.start(t, ctx, dir)
			// The fixture opts into record delivery, which refuses only the review fallback.
			var refused approval.Refusal
			if !errors.As(err, &refused) || refused.Code != "check_evidence_local_only" || f.writeChecks.Load() != 0 {
				t.Fatalf("the DEC-88 review fallback was not selected: %v", err)
			}
		})
	})
}
