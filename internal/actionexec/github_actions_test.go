package actionexec

import (
	"context"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

const (
	fixtureChecksPath = fixtureRepo + "/commits/" + fixtureHead + "/check-runs"
	fixtureRunsPath   = fixtureRepo + "/actions/runs"
	fixtureJobsPath   = fixtureRunsPath + "/12/attempts/2/jobs"
	permissionMessage = "Resource not accessible by personal access token"
)

func permissionReply() *http.Response {
	return jsonReply(403, map[string]string{"message": permissionMessage})
}

type actionsFixture struct {
	checks                   func(*http.Request) *http.Response
	runs, jobs               func(string) *http.Response
	runRequests, jobRequests int
}

func attachActions(m *mergeFixture) *actionsFixture {
	a := &actionsFixture{
		checks: func(*http.Request) *http.Response { return permissionReply() },
		runs: func(string) *http.Response {
			return actionsRunsReply(actionsRun{12, 2, fixtureHead, "completed", "success"})
		},
		jobs: func(string) *http.Response {
			return actionsJobsReply(actionsJob{3, 12, nil, "ci", "completed", "success"})
		},
	}
	m.f.extraReply = func(r *http.Request) *http.Response {
		q := r.URL.Query()
		switch r.URL.Path {
		case fixtureChecksPath:
			return a.checks(r)
		case fixtureRunsPath, fixtureJobsPath:
			if r.Method != http.MethodGet || q.Get("per_page") != "100" || q.Get("page") == "" {
				m.t.Error("Actions read did not use guarded paging")
			}
			if r.URL.Path == fixtureRunsPath {
				a.runRequests++
				if q.Get("head_sha") != fixtureHead || q.Get("status") != "" {
					m.t.Error("Actions runs must include all statuses for the pinned head")
				}
				return a.runs(q.Get("page"))
			}
			a.jobRequests++
			return a.jobs(q.Get("page"))
		}
		return nil
	}
	return a
}

func actionsRunsReply(runs ...actionsRun) *http.Response {
	return jsonReply(200, map[string]any{"workflow_runs": append([]actionsRun{}, runs...), "total_count": len(runs)})
}

func actionsJobsReply(jobs ...actionsJob) *http.Response {
	return jsonReply(200, map[string]any{"jobs": append([]actionsJob{}, jobs...), "total_count": len(jobs)})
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
				if r.Destination[approval.MergeEvidenceKey] != approval.MergeEvidenceFallback || a.runRequests != 1 {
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
	m.h.preflight = newBudget(7, 2) // enough to reach Actions runs, but not to read their jobs
	_, err := m.h.Resolve(t.Context(), m.p)
	if code, _ := reason(err); code != "busy" || a.runRequests != 1 || a.jobRequests != 0 || m.f.requests != 7 {
		t.Fatalf("got %v after %d reads (%d runs, %d jobs)", err, m.f.requests, a.runRequests, a.jobRequests)
	}
}

func TestMergeFallbackNeedsCompletedRunsAndPassingJobs(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		change     func(*actionsFixture)
	}{
		{"queued run", "checks_not_green", func(a *actionsFixture) {
			a.runs = func(string) *http.Response { return actionsRunsReply(actionsRun{12, 2, fixtureHead, "queued", ""}) }
		}},
		{"failed run with passing jobs", "checks_not_green", func(a *actionsFixture) {
			a.runs = func(string) *http.Response {
				return actionsRunsReply(actionsRun{12, 2, fixtureHead, "completed", "failure"})
			}
			// Keep the default passing job fixture, so ignoring the run conclusion would let it through.
		}},
		{"wrong head", "unavailable", func(a *actionsFixture) {
			a.runs = func(string) *http.Response {
				return actionsRunsReply(actionsRun{12, 2, fixtureSHA, "completed", "success"})
			}
		}},
		{"job from a different attempt", "unavailable", func(a *actionsFixture) {
			attempt := int64(1)
			a.jobs = func(string) *http.Response {
				return actionsJobsReply(actionsJob{3, 12, &attempt, "ci", "completed", "success"})
			}
		}},
		{"queued job", "checks_not_green", func(a *actionsFixture) {
			a.jobs = func(string) *http.Response { return actionsJobsReply(actionsJob{3, 12, nil, "ci", "queued", ""}) }
		}},
		{"failed job on later page", "checks_not_green", func(a *actionsFixture) {
			a.jobs = func(page string) *http.Response {
				job := actionsJob{3, 12, nil, "ci", "completed", "success"}
				if page == "2" {
					job.ID, job.Conclusion = 4, "failure"
				}
				return jsonReply(200, map[string]any{"total_count": 2, "jobs": []actionsJob{job}})
			}
		}},
		{"missing jobs in completed run", "unavailable", func(a *actionsFixture) {
			a.jobs = func(string) *http.Response { return actionsJobsReply() }
		}},
		{"missing job on later page", "unavailable", func(a *actionsFixture) {
			a.jobs = func(page string) *http.Response {
				jobs := []actionsJob{}
				if page == "1" {
					jobs = append(jobs, actionsJob{3, 12, nil, "ci", "completed", "success"})
				}
				return jsonReply(200, map[string]any{"total_count": 2, "jobs": jobs})
			}
		}},
		{"runs refused", "unavailable", func(a *actionsFixture) {
			a.runs = func(string) *http.Response { return permissionReply() }
		}},
		{"jobs refused", "unavailable", func(a *actionsFixture) {
			a.jobs = func(string) *http.Response { return permissionReply() }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mergeTest(t)
			tc.change(attachActions(m))
			_, err := m.h.Resolve(t.Context(), m.p)
			if code, detail := reason(err); code != tc.code || strings.Contains(detail, permissionMessage) {
				t.Fatalf("got %q / %q, want %q", code, detail, tc.code)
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
				return jsonReply(200, map[string]any{"total_count": total, "workflow_runs": []actionsRun{{id, 2, fixtureHead, "completed", "success"}}})
			}
			_, err := m.h.Resolve(t.Context(), m.p)
			if code, detail := reason(err); code != "unavailable" || detail != "GitHub Actions runs: "+tc.why || a.runRequests != tc.reads || a.jobRequests != 0 {
				t.Fatalf("got %q / %q after %d run and %d job reads", code, detail, a.runRequests, a.jobRequests)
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
					" for head aaaaaaa · Actions: no runs for this head · Commit statuses: 1 passed. Not verified by Beacon: check runs from other apps."
				if r.Facts["Checks"] != want || a.jobRequests != 0 {
					t.Fatalf("unexpected Checks row: %v", r.Facts["Checks"])
				}
			}
		})
	}
}

func TestMergeFallbackShowsGitHubOnlyRequiredChecks(t *testing.T) {
	m := mergeTest(t)
	a := attachActions(m)
	a.jobs = func(string) *http.Response {
		return actionsJobsReply(actionsJob{3, 12, nil, "ci", "completed", "success"},
			actionsJob{4, 12, nil, "runner-supplied name", "completed", "neutral"},
			actionsJob{5, 12, nil, "runner-supplied name", "completed", "skipped"})
	}
	m.f.rule = []string{"deploy-preview", "ci", "lint"}
	m.f.statusPages = [][]map[string]string{{{"context": "lint", "state": "success"}}}
	r, err := m.h.Resolve(t.Context(), m.p)
	requireOK(t, err)
	const want = "Check runs are not readable with this token. Used instead: GitHub merge state clean for head aaaaaaa · Actions: 3 jobs passed · Commit statuses: 1 passed. Not verified by Beacon: check runs from other apps; required checks deploy-preview (GitHub's verdict only)."
	if r.Facts["Checks"] != want {
		t.Fatalf("unexpected Checks row: %v", r.Facts["Checks"])
	}
	m.f.rule = []string{"injected\nverdict"}
	if _, err := m.h.Resolve(t.Context(), m.p); err == nil || err.Error() != "unavailable" {
		t.Fatal("unvalidated required name did not refuse", err)
	}
}

func TestMergeFallbackDoesNotCreditAnActionsJobForAnotherApp(t *testing.T) {
	for _, tc := range []struct {
		path, field string
		app         any
		job, only   bool
	}{
		{"/rules/branches/main", "integration_id", int64(42), true, true},
		{"/branches/main", "app_id", int64(42), true, true},
		{"/rules/branches/main", "integration_id", int64(42), false, true},
		{"/rules/branches/main", "integration_id", int64(15368), true, false},
		{"/branches/main", "app_id", int64(15368), false, true},
		{"/branches/main", "app_id", nil, false, false},
		{"/branches/main", "app_id", int64(-1), false, false},
	} {
		m := mergeTestAt(t, "https://api.github.com")
		a := attachActions(m)
		if !tc.job {
			a.jobs = func(string) *http.Response {
				return actionsJobsReply(actionsJob{3, 12, nil, "different", "completed", "success"})
			}
		}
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
			t.Fatalf("app %v from %s, matching job %v: %s", tc.app, tc.field, tc.job, got)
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
			if code, _ := reason(err); code != tc.code || m.f.pulls != 2 || a.jobRequests != 1 {
				t.Fatalf("got %v after %d pull and %d job reads", err, m.f.pulls, a.jobRequests)
			}
		})
	}
}

func TestMergeFinalEvidenceCannotBeWeaker(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		readFallback, writeFallback bool
		code                        string
	}{
		{"checks to fallback", false, true, "check_evidence_weaker"},
		{"fallback to checks", true, false, ""},
		{"fallback to fallback", true, true, ""},
		{"checks to checks", false, false, ""},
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
			f, err := approval.Freeze(m.p, r.Binding, "")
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
	if !maps.Equal(r.Facts, want) || !maps.Equal(r.Destination, dest) || m.f.pulls != 1 {
		t.Fatalf("normal review changed: %v", r.Facts)
	}
}
