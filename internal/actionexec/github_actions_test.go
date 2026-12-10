package actionexec

import (
	"context"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const (
	fixtureChecksPath = fixtureRepo + "/commits/" + fixtureHead + "/check-runs"
	fixtureRunsPath   = fixtureRepo + "/actions/runs"
	permissionMessage = "Resource not accessible by personal access token"
)

func permissionReply() *http.Response {
	return jsonReply(403, map[string]string{"message": permissionMessage})
}

type actionsFixture struct {
	checks      func(*http.Request) *http.Response
	runs        func(string) *http.Response
	runRequests int
}

func passingActionsRun(id int64) actionsRun {
	return actionsRun{ID: id, WorkflowID: id, Number: 1, Attempt: 2, Started: time.Unix(1_800_000_000, 0).UTC(),
		Head: fixtureHead, Status: "completed", Conclusion: "success"}
}

func attachActions(m *mergeFixture) *actionsFixture {
	a := &actionsFixture{
		checks: func(*http.Request) *http.Response { return permissionReply() },
		runs: func(string) *http.Response {
			return actionsRunsReply(passingActionsRun(12))
		},
	}
	m.f.extraReply = func(r *http.Request) *http.Response {
		q := r.URL.Query()
		switch r.URL.Path {
		case fixtureChecksPath:
			return a.checks(r)
		case fixtureRunsPath:
			if r.Method != http.MethodGet || q.Get("per_page") != "100" || q.Get("page") == "" {
				m.t.Error("Actions read did not use guarded paging")
			}
			a.runRequests++
			if q.Get("head_sha") != fixtureHead || q.Get("status") != "" {
				m.t.Error("Actions runs must include all statuses for the pinned head")
			}
			return a.runs(q.Get("page"))
		}
		return nil
	}
	return a
}

func actionsRunsReply(runs ...actionsRun) *http.Response {
	return jsonReply(200, map[string]any{"workflow_runs": append([]actionsRun{}, runs...), "total_count": len(runs)})
}

func TestMergeCheckPermissionIsNotARateLimit(t *testing.T) {
	for _, tc := range []struct {
		name, message, header, value string
		status                       int
		want                         string
	}{
		{"permission", permissionMessage, "", "", 403, ""},
		{"permission with quota", permissionMessage, "X-RateLimit-Remaining", "99", 403, ""},
		{"primary rate limit", permissionMessage, "X-RateLimit-Remaining", "0", 403, "HTTP 403"},
		{"secondary rate limit with header", permissionMessage, "Retry-After", "30", 403, "HTTP 403"},
		{"secondary rate limit without header", "You have exceeded a secondary rate limit.", "X-RateLimit-Remaining", "99", 403, "HTTP 403"},
		{"bare forbidden", "Forbidden", "X-Accepted-GitHub-Permissions", "checks=read", 403, "HTTP 403"},
		{"integration refusal", "Resource not accessible by integration", "", "", 403, "HTTP 403"},
		{"conflicting quota information", permissionMessage, "X-RateLimit-Remaining", "wat", 403, "HTTP 403"},
		{"malformed body", "", "", "", 403, "HTTP 403"},
		{"other status", permissionMessage, "", "", 404, "HTTP 404"},
		{"malformed success", "", "", "", 200, "incomplete or invalid response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mergeTest(t)
			a := attachActions(m)
			a.checks = func(*http.Request) *http.Response {
				res := jsonReply(tc.status, map[string]string{"message": tc.message})
				if tc.message == "" {
					res.Body = io.NopCloser(strings.NewReader(`{"message":`))
				}
				if tc.header != "" {
					res.Header.Set(tc.header, tc.value)
				}
				return res
			}
			r, err := m.h.Resolve(t.Context(), m.p)
			if tc.want == "" {
				requireOK(t, err)
				if r.MergeEvidence != approval.MergeEvidenceWorkflowRuns || a.runRequests != 1 {
					t.Fatal("permission refusal did not use fallback")
				}
			} else if code, detail := reason(err); code != "unavailable" || detail != "GitHub check runs: "+tc.want || a.runRequests != 0 {
				t.Fatalf("got %q / %q, Actions reads %d", code, detail, a.runRequests)
			}
		})
	}
	t.Run("timeout", func(t *testing.T) {
		m := mergeTest(t)
		a := attachActions(m)
		m.f.interrupt = func(r *http.Request) error {
			if r.URL.Path == fixtureChecksPath {
				return context.DeadlineExceeded
			}
			return nil
		}
		_, err := m.h.Resolve(t.Context(), m.p)
		if code, detail := reason(err); code != "unavailable" || detail != "GitHub check runs: no complete response" || a.runRequests != 0 {
			t.Fatalf("got %q / %q, Actions reads %d", code, detail, a.runRequests)
		}
	})
	t.Run("a later page cannot discard readable checks", func(t *testing.T) {
		m := mergeTest(t)
		a := attachActions(m)
		a.checks = func(r *http.Request) *http.Response {
			if r.URL.Query().Get("page") == "1" {
				return jsonReply(200, map[string]any{"total_count": 2, "check_runs": m.f.runs})
			}
			return permissionReply()
		}
		_, err := m.h.Resolve(t.Context(), m.p)
		if code, detail := reason(err); code != "unavailable" || detail != "GitHub check runs: HTTP 403" || a.runRequests != 0 {
			t.Fatalf("got %q / %q, Actions reads %d", code, detail, a.runRequests)
		}
	})
}

func TestMergeFallbackReadsSpendPreflightBudget(t *testing.T) {
	m := mergeTest(t)
	a := attachActions(m)
	m.h.preflight = newBudget(6, 2) // enough to reach check runs, but not the Actions run list
	_, err := m.h.Resolve(t.Context(), m.p)
	if code, _ := reason(err); code != "busy" || a.runRequests != 0 || m.f.requests != 6 {
		t.Fatalf("got %v after %d reads (%d run lists)", err, m.f.requests, a.runRequests)
	}
}

func TestMergeFallbackReadsThirtyWorkflowsInOneRequest(t *testing.T) {
	m := mergeTest(t)
	a := attachActions(m)
	runs := make([]actionsRun, 30)
	for i := range runs {
		runs[i] = passingActionsRun(int64(i + 1))
	}
	runs[0].Conclusion, runs[1].Conclusion = "neutral", "skipped"
	a.runs = func(string) *http.Response { return actionsRunsReply(runs...) }
	r, err := m.h.Resolve(t.Context(), m.p)
	requireOK(t, err)
	if a.runRequests != 1 || m.f.requests != 9 || !strings.Contains(r.Facts["Checks"].(string), "Actions: 30 workflow runs passed ·") {
		t.Fatalf("got %v after %d run-list requests and %d total requests", r.Facts, a.runRequests, m.f.requests)
	}
	f, err := r.Freeze(m.p, "")
	requireOK(t, err)
	requireOK(t, m.j.ApproveAll([]approval.Frozen{f}, []byte("fixture-credential"), nil, m.at))
	v, err := m.j.StartAsserted(m.p.ID, m.at)
	requireOK(t, err)
	m.run(v)
	m.want("executed", "reply", "", 1)
	if a.runRequests != 2 || m.f.requests != 19 { // nine reads with each token plus the merge PUT
		t.Fatalf("got %d run-list requests and %d total requests", a.runRequests, m.f.requests)
	}
}

func TestMergeFallbackCountsLatestWorkflowRunAcrossPages(t *testing.T) {
	for _, tc := range []struct {
		name               string
		number, attempt    int64
		startOffset        time.Duration
		status, wantDetail string
	}{
		{"earlier rerun failed", 2, 3, -time.Minute, "completed", ""},
		{"newer rerun failed", 2, 3, time.Minute, "completed", "An Actions run has not passed."},
		{"newer rerun in progress", 2, 3, time.Minute, "in_progress", "An Actions run has not completed."},
		{"earlier rerun in progress", 2, 3, -time.Minute, "in_progress", "An Actions run has not completed."},
		{"same start, higher number", 4, 1, 0, "completed", "An Actions run has not passed."},
		{"same start, lower attempt", 3, 1, 0, "completed", ""},
		{"same start, higher attempt", 3, 3, 0, "completed", "An Actions run has not passed."},
		{"ambiguous tie", 3, 2, 0, "completed", "An Actions run has not passed."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mergeTest(t)
			a := attachActions(m)
			first, second := passingActionsRun(12), passingActionsRun(13)
			first.Number = 3
			second.WorkflowID, second.Number, second.Attempt, second.Conclusion = first.WorkflowID, tc.number, tc.attempt, "failure"
			second.Started, second.Status = first.Started.Add(tc.startOffset), tc.status
			a.runs = func(page string) *http.Response {
				run := first
				if page == "2" {
					run = second
				}
				return jsonReply(200, map[string]any{"total_count": 2, "workflow_runs": []actionsRun{run}})
			}
			r, err := m.h.Resolve(t.Context(), m.p)
			if a.runRequests != 2 {
				t.Fatalf("got %d pages, want two", a.runRequests)
			}
			if tc.wantDetail != "" {
				if code, detail := reason(err); code != "checks_not_green" || detail != tc.wantDetail {
					t.Fatalf("got %q / %q, want checks_not_green / %q", code, detail, tc.wantDetail)
				}
				return
			}
			requireOK(t, err)
			if !strings.Contains(r.Facts["Checks"].(string), "Actions: 1 workflow run passed ·") {
				t.Fatalf("did not count just one run: %v", r.Facts)
			}
		})
	}
}

func TestMergeFallbackRefusesNonPassingWorkflowRuns(t *testing.T) {
	for _, tc := range []struct{ status, conclusion string }{
		{"queued", "success"}, {"in_progress", "success"}, {"waiting", "success"},
		{"requested", "success"}, {"pending", "success"}, {"unknown_status", "success"},
		{"completed", "failure"}, {"completed", "cancelled"}, {"completed", "timed_out"},
		{"completed", "action_required"}, {"completed", "stale"}, {"completed", "startup_failure"},
		{"completed", "unknown_conclusion"}, {"completed", ""},
	} {
		t.Run(tc.status+"/"+tc.conclusion, func(t *testing.T) {
			m := mergeTest(t)
			a := attachActions(m)
			run := passingActionsRun(12)
			run.Status, run.Conclusion = tc.status, tc.conclusion
			a.runs = func(string) *http.Response { return actionsRunsReply(run) }
			_, err := m.h.Resolve(t.Context(), m.p)
			if code, _ := reason(err); code != "checks_not_green" {
				t.Fatalf("got %v, want checks_not_green", err)
			}
			m.want("pending", "", "", 0)
		})
	}
}

func TestMergeFallbackRejectsIncompleteRunLists(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second int
		secondID      int64
		reads         int
		why           string
	}{
		{"total changed between pages", 2, 3, 13, 2, "incomplete or invalid response"},
		{"GitHub search cap", 1000, 0, 0, 1, "the run list reached GitHub's search limit"},
		{"duplicate run across pages", 2, 2, 12, 2, "incomplete or invalid response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mergeTest(t)
			a := attachActions(m)
			a.runs = func(page string) *http.Response {
				total, id := tc.first, int64(12)
				if page == "2" {
					total, id = tc.second, tc.secondID
				}
				return jsonReply(200, map[string]any{"total_count": total, "workflow_runs": []actionsRun{passingActionsRun(id)}})
			}
			_, err := m.h.Resolve(t.Context(), m.p)
			if code, detail := reason(err); code != "unavailable" || detail != "GitHub Actions runs: "+tc.why || a.runRequests != tc.reads {
				t.Fatalf("got %q / %q after %d run reads", code, detail, a.runRequests)
			}
		})
	}
}

func TestMergeFallbackRefusesInvalidRunList(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*actionsRun)
		why    string
	}{
		{"wrong head", func(r *actionsRun) { r.Head = fixtureSHA }, "incomplete or invalid response"},
		{"missing workflow id", func(r *actionsRun) { r.WorkflowID = 0 }, "incomplete or invalid response"},
		{"missing run number", func(r *actionsRun) { r.Number = 0 }, "incomplete or invalid response"},
		{"missing attempt", func(r *actionsRun) { r.Attempt = 0 }, "incomplete or invalid response"},
		{"refused list", nil, "HTTP 403"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mergeTest(t)
			a := attachActions(m)
			a.runs = func(string) *http.Response {
				if tc.change == nil {
					return permissionReply()
				}
				run := passingActionsRun(12)
				tc.change(&run)
				return actionsRunsReply(run)
			}
			_, err := m.h.Resolve(t.Context(), m.p)
			if code, detail := reason(err); code != "unavailable" || detail != "GitHub Actions runs: "+tc.why {
				t.Fatalf("got %q / %q", code, detail)
			}
		})
	}
}

func TestMergeFallbackRequiresRunStartedAt(t *testing.T) {
	for name, timestamp := range map[string]string{"missing": "", "unparseable": `,"run_started_at":"not a timestamp"`} {
		t.Run(name, func(t *testing.T) {
			m := mergeTest(t)
			a := attachActions(m)
			a.runs = func(string) *http.Response {
				res := jsonReply(200, nil)
				res.Body = io.NopCloser(strings.NewReader(`{"total_count":1,"workflow_runs":[{"id":12,"workflow_id":1,"run_number":1,"run_attempt":1,"head_sha":"` + fixtureHead +
					`","status":"completed","conclusion":"success"` + timestamp + `}]}`))
				return res
			}
			_, err := m.h.Resolve(t.Context(), m.p)
			if code, detail := reason(err); code != "unavailable" || detail != "GitHub Actions runs: incomplete or invalid response" {
				t.Fatalf("got %q / %q", code, detail)
			}
		})
	}
}

func TestMergeFallbackZeroRunsStillNeedsGitHubStateAndStatuses(t *testing.T) {
	for _, tc := range []struct{ name, state, status, code string }{
		{"clean", "clean", "success", ""},
		{"has hooks", "has_hooks", "success", ""},
		{"unstable", "unstable", "success", "not_mergeable"},
		{"blocked", "blocked", "success", "not_mergeable"},
		{"unknown", "unknown", "success", "not_mergeable"},
		{"status failed", "clean", "failure", "checks_not_green"},
		{"status pending", "clean", "pending", "checks_not_green"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mergeTest(t)
			a := attachActions(m)
			a.runs = func(string) *http.Response { return actionsRunsReply() }
			m.f.mergeableState = tc.state
			m.f.statusPages = [][]map[string]string{{{"context": "ci", "state": tc.status}}}
			r, err := m.h.Resolve(t.Context(), m.p)
			if code, _ := reason(err); code != tc.code {
				t.Fatalf("got %v, want %q", err, tc.code)
			}
			if tc.code == "" {
				want := "Check runs are not readable with this token. Used instead: GitHub merge state " + tc.state +
					" for head aaaaaaa · Actions: no runs for this head · Commit statuses: 1 passed. Not verified by Beacon: individual Actions jobs and check runs from other apps."
				if r.Facts["Checks"] != want || a.runRequests != 1 {
					t.Fatalf("unexpected Checks row: %v", r.Facts["Checks"])
				}
			}
		})
	}
}

func TestMergeFallbackShowsGitHubOnlyRequiredChecks(t *testing.T) {
	m := mergeTest(t)
	attachActions(m)
	m.f.rule = []string{"deploy-preview", "ci", "lint"}
	m.f.statusPages = [][]map[string]string{{{"context": "lint", "state": "success"}}}
	r, err := m.h.Resolve(t.Context(), m.p)
	requireOK(t, err)
	const want = "Check runs are not readable with this token. Used instead: GitHub merge state clean for head aaaaaaa · Actions: 1 workflow run passed · Commit statuses: 1 passed. Not verified by Beacon: individual Actions jobs and check runs from other apps; required checks ci, deploy-preview (GitHub's verdict only)."
	if r.Facts["Checks"] != want {
		t.Fatalf("unexpected Checks row: %v", r.Facts["Checks"])
	}
	m.f.rule = []string{"injected\nverdict"}
	if _, err := m.h.Resolve(t.Context(), m.p); err == nil || err.Error() != "unavailable" {
		t.Fatal("unvalidated required name did not refuse", err)
	}
}

func TestMergeFallbackDoesNotCreditCommitStatusForAnApp(t *testing.T) {
	for _, tc := range []struct {
		path, field string
		app         any
		only        bool
	}{
		{"/rules/branches/main", "integration_id", int64(42), true},
		{"/branches/main", "app_id", int64(42), true},
		{"/rules/branches/main", "integration_id", int64(15368), true},
		{"/branches/main", "app_id", int64(15368), true},
		{"/branches/main", "app_id", nil, false},
		{"/branches/main", "app_id", int64(-1), false},
	} {
		m := mergeTestAt(t, "https://api.github.com")
		attachActions(m)
		m.f.classic = []string{"ci"} // A duplicate unqualified name cannot override an app restriction.
		m.f.statusPages = [][]map[string]string{{{"context": "ci", "state": "success"}}}
		next := m.f.extraReply
		m.f.extraReply = func(r *http.Request) *http.Response {
			if r.URL.Path != fixtureRepo+tc.path {
				return next(r)
			}
			checks := []map[string]any{{"context": "ci", tc.field: tc.app}}
			if tc.field == "integration_id" {
				return jsonReply(200, []map[string]any{{"type": "required_status_checks", "parameters": map[string]any{"required_status_checks": checks}}})
			}
			return jsonReply(200, map[string]any{"protection": map[string]any{"required_status_checks": map[string]any{"contexts": m.f.classic, "checks": checks}}})
		}
		r, err := m.h.Resolve(t.Context(), m.p)
		requireOK(t, err)
		if got := r.Facts["Checks"].(string); strings.Contains(got, "required checks ci (GitHub's verdict only)") != tc.only {
			t.Fatalf("app %v from %s: %s", tc.app, tc.field, got)
		}
	}
}

func TestMergeFallbackShowsUnreadableRequiredChecks(t *testing.T) {
	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/rules/branches/main", http.StatusForbidden},
		{"/branches/main", http.StatusNotFound},
	} {
		m := mergeTest(t)
		attachActions(m)
		m.f.rule = nil
		next := m.f.extraReply
		m.f.extraReply = func(r *http.Request) *http.Response {
			if r.URL.Path == fixtureRepo+tc.path {
				return jsonReply(tc.status, nil)
			}
			return next(r)
		}
		r, err := m.h.Resolve(t.Context(), m.p)
		requireOK(t, err)
		if got := r.Facts["Checks"].(string); !strings.HasSuffix(got, "required checks could not be read.") {
			t.Fatalf("hidden endpoint %s not described: %s", tc.path, got)
		}
	}
}

func TestMergeFallbackConfirmsPullAfterChecks(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		move       func(*fakeGitHub)
	}{
		{"head", "head_moved", func(f *fakeGitHub) { f.head = fixtureSHA }},
		{"base ref", "base_changed", func(f *fakeGitHub) { f.base = "release" }},
		{"base SHA", "base_changed", func(f *fakeGitHub) { f.baseSHA = fixtureSHA }},
		{"merge state", "not_mergeable", func(f *fakeGitHub) { f.mergeableState = "unstable" }},
		{"mergeable null", "mergeability_unknown", func(f *fakeGitHub) { f.mergeable = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mergeTest(t)
			a := attachActions(m)
			m.f.afterPull = func(f *fakeGitHub) {
				if f.pulls == 1 {
					tc.move(f)
				}
			}
			_, err := m.h.Resolve(t.Context(), m.p)
			if code, _ := reason(err); code != tc.code || m.f.pulls != 2 || a.runRequests != 1 {
				t.Fatalf("got %v after %d pull and %d run-list reads", err, m.f.pulls, a.runRequests)
			}
		})
	}
}

func TestWindowMergeFallbackClassifiesBaseMoveAfterChecks(t *testing.T) {
	for _, tc := range []struct {
		state, code string
		transient   bool
	}{
		{"clean", "not_mergeable", true},
		{"behind", "base_changed", false},
		{"blocked", "base_changed", false},
		{"draft", "base_changed", false},
	} {
		t.Run(tc.state, func(t *testing.T) {
			m := mergeTest(t)
			a := attachActions(m)
			m.f.afterPull = func(f *fakeGitHub) {
				if f.pulls == 1 {
					f.baseSHA, f.mergeableState = fixtureSHA, tc.state
				}
			}
			_, err := m.h.ResolveWindow(t.Context(), m.p)
			if code, transient := approval.WindowPreflightRefusal(err); code != tc.code || transient != tc.transient || m.f.pulls != 2 || a.runRequests != 1 || m.f.puts != 0 {
				t.Fatalf("got %q transient=%t after %d PR reads, %d run-list reads and %d writes", code, transient, m.f.pulls, a.runRequests, m.f.puts)
			}
		})
	}
}

func TestMergeFinalEvidenceCannotBeWeaker(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		readFallback, writeFallback bool
		legacyApproval              bool
		code                        string
	}{
		{"checks to workflows", false, true, false, "check_evidence_weaker"},
		{"workflows to checks", true, false, false, ""},
		{"workflows to workflows", true, true, false, ""},
		{"checks to checks", false, false, false, ""},
		{"legacy jobs to workflows", true, true, true, "check_evidence_weaker"},
		{"legacy jobs to checks", true, false, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mergeTest(t)
			a := attachActions(m)
			a.checks = func(r *http.Request) *http.Response {
				if r.Header.Get("Authorization") == "Bearer fixture-read" && tc.readFallback ||
					r.Header.Get("Authorization") == "Bearer fixture-write" && tc.writeFallback {
					return permissionReply()
				}
				return nil
			}
			r, err := m.h.Resolve(t.Context(), m.p)
			requireOK(t, err)
			if tc.legacyApproval {
				r.MergeEvidence = approval.MergeEvidenceJobs
			}
			f, err := r.Freeze(m.p, "")
			requireOK(t, err)
			requireOK(t, m.j.ApproveAll([]approval.Frozen{f}, []byte("fixture-credential"), nil, m.at))
			v, err := m.j.StartAsserted(m.p.ID, m.at)
			requireOK(t, err)
			m.run(v)
			if tc.code == "" {
				m.want("executed", "reply", "", 1)
			} else {
				m.want("failed", "pre_dispatch", tc.code, 0)
			}
		})
	}
}

func TestMergeNormalChecksOutputUnchanged(t *testing.T) {
	m := mergeTest(t)
	m.f.mergeableState = "unstable"
	r, err := m.h.Resolve(t.Context(), m.p)
	requireOK(t, err)
	want := approval.Object{"Title": "Fixture title", "Mergeable": "unstable", "Reviews": "no changes requested", "Checks": "1 passed", "Head": fixtureHead}
	dest := approval.Object{"repository_id": int64(456), "pr": int64(140), "base": "main"}
	if !maps.Equal(r.Facts, want) || !maps.Equal(r.Destination, dest) || r.MergeEvidence != "" || m.f.pulls != 1 {
		t.Fatalf("normal review changed: %v", r.Facts)
	}
}
