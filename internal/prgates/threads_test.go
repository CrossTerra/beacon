package prgates

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// A Bugbot run that completed skipped or neutral, with none pending or otherwise unsuccessful,
// is reported as not run, for review loops only: the gate itself is unchanged.
func TestBugbotNotRun(t *testing.T) {
	for _, tc := range []struct {
		name   string
		runs   []fields
		notRun bool
	}{
		{"success", []fields{run(3, "Cursor Bugbot", "cursor", "completed", "success")}, false},
		{"skipped", []fields{run(3, "Cursor Bugbot", "cursor", "completed", "skipped")}, true},
		{"neutral", []fields{run(3, "Cursor Bugbot", "cursor", "completed", "neutral")}, true},
		{"skipped beside a success", []fields{run(3, "Cursor Bugbot", "cursor", "completed", "success"), run(4, "Cursor Bugbot", "cursor-bugbot", "completed", "skipped")}, true},
		{"skipped beside a pending run", []fields{run(3, "Cursor Bugbot", "cursor", "completed", "skipped"), run(4, "Cursor Bugbot", "cursor-bugbot", "in_progress", nil)}, false},
		{"skipped beside a failure", []fields{run(3, "Cursor Bugbot", "cursor", "completed", "skipped"), run(4, "Cursor Bugbot", "cursor-bugbot", "completed", "failure")}, false},
		{"failure", []fields{run(3, "Cursor Bugbot", "cursor", "completed", "failure")}, false},
		{"another app's skipped check", []fields{run(3, "Cursor Bugbot", "cursor", "completed", "success"), run(5, "Cursor Bugbot", "other-app", "completed", "skipped")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture()
			f.runs = append([]fields{run(2, "build", "actions", "completed", "success")}, tc.runs...)
			r := f.evaluate(t, headA)
			if r.Bugbot.NotRun != tc.notRun {
				t.Fatalf("not run %v, gate %+v", r.Bugbot.NotRun, r.Gates.BugbotCheck)
			}
			if tc.notRun && r.Gates.BugbotCheck != (Gate{Fail, "bugbot_check_not_successful"}) {
				t.Fatalf("the gate changed: %+v", r.Gates.BugbotCheck)
			}
		})
	}
}

func bugbotThreadNode(id, path string, line any, resolved bool, kind, login, body string) fields {
	return fields{"id": id, "isResolved": resolved, "path": path, "line": line, "originalLine": 9,
		"comments": fields{"nodes": []fields{{"body": body, "author": fields{"__typename": kind, "login": login}, "replyTo": nil}}}}
}

func listThreads(t *testing.T, pages []fields, target Target) ([]Thread, ThreadsRead) {
	t.Helper()
	n := 0
	return BugbotThreads(t.Context(), func(_ context.Context, method, path string, _ url.Values, body any) (int, http.Header, []byte, error) {
		query := body.(map[string]any)
		vars := query["variables"].(map[string]any)
		if method != http.MethodPost || path != GraphQLPath || query["query"] != bugbotThreadsQuery || vars["number"] != int64(7) || n >= len(pages) {
			t.Fatal("unexpected thread read")
		}
		if (n == 0) != (vars["after"] == (*string)(nil)) {
			t.Fatalf("page %d asked for cursor %v", n, vars["after"])
		}
		n++
		return reply(graph("Acme/Project", pages[n-1]))
	}, target)
}

func threadPull(head, baseRef, baseOID string, threads fields) fields {
	return fields{"id": "PR_test", "number": 7, "headRefOid": head, "baseRefOid": baseOID, "baseRefName": baseRef, "state": "OPEN", "reviewThreads": threads}
}

// The loop's thread listing names only unresolved threads whose first comment is from a Bugbot
// app, with path, line and first line. The base tip may move between pages; the head and the base
// ref may not.
func TestBugbotThreads(t *testing.T) {
	target := Target{Repo: "acme/project", Number: 7, ExpectedHead: headA, ExpectedBase: "main"}
	cursor := "c1"
	first := threadPull(headA, "main", headB, threadList(4, true, cursor,
		bugbotThreadNode("PRRT_1", "a/b.go", 12, false, "Bot", "cursor[bot]", "\n\n### Nil   dereference\n\nMore text."),
		bugbotThreadNode("PRRT_2", "c.go", nil, false, "User", "cursor", "A user named like Bugbot."),
	))
	second := threadPull(headA, "main", headA, threadList(4, false, nil,
		bugbotThreadNode("PRRT_3", "d.go", 4, true, "Bot", "cursor[bot]", "Resolved."),
		bugbotThreadNode("PRRT_4", "e.go", nil, false, "Bot", "cursor-bugbot[bot]", strings.Repeat("x", 300)),
	))
	threads, read := listThreads(t, []fields{first, second}, target)
	if read != ThreadsListed || len(threads) != 2 {
		t.Fatalf("%v %+v", read, threads)
	}
	if threads[0] != (Thread{ID: "PRRT_1", Path: "a/b.go", Line: 12, Text: "### Nil dereference"}) ||
		threads[1].ID != "PRRT_4" || threads[1].Line != 9 || len([]rune(threads[1].Text)) != threadTextMax+1 {
		t.Fatalf("threads %+v", threads)
	}
	for name, tc := range map[string]struct {
		pages []fields
		want  ThreadsRead
	}{
		"head moved":       {[]fields{threadPull(headB, "main", headB, threadList(0, false, nil))}, ThreadsHeadMoved},
		"base ref changed": {[]fields{first, threadPull(headA, "develop", headB, threadList(4, false, nil))}, ThreadsBaseChanged},
		"unknown author": {[]fields{threadPull(headA, "main", headB, threadList(1, false, nil,
			fields{"id": "PRRT_5", "isResolved": false, "path": "a.go", "comments": fields{"nodes": []fields{{"body": "x", "author": nil, "replyTo": nil}}}}))}, ThreadsUnavailable},
		"inconsistent count": {[]fields{threadPull(headA, "main", headB, threadList(2, false, nil))}, ThreadsUnavailable},
	} {
		if _, read := listThreads(t, tc.pages, target); read != tc.want {
			t.Errorf("%s: %v", name, read)
		}
	}
}

// Beside the gates, a read reports what review loops need: a Bugbot run still pending, the checks
// the CI gate classified as failing (a neutral run included), a base tip that moved between the
// first and final reads, and a target's node IDs.
func TestResultObservations(t *testing.T) {
	f := newFixture()
	f.runs = []fields{run(2, "build", "actions", "completed", "neutral"),
		run(3, "Cursor Bugbot", "cursor", "completed", "failure"), run(4, "Cursor Bugbot", "cursor-bugbot", "in_progress", nil)}
	f.statuses = []fields{{"context": "lint", "state": "error", "target_url": "https://ci.example/lint"}, {"context": "docs", "state": "success"}}
	r := f.evaluate(t, headA)
	if r.Gates.CI != (Gate{Fail, "check_run_failed"}) || !r.Bugbot.Pending || r.Bugbot.NotRun ||
		len(r.Failing) != 2 || r.Failing[0] != (FailingCheck{"build", "neutral", ""}) || r.Failing[1] != (FailingCheck{"lint", "error", "https://ci.example/lint"}) {
		t.Fatalf("%+v %+v %+v", r.Gates.CI, r.Bugbot, r.Failing)
	}

	f = newFixture()
	moved := fields{}
	for k, v := range f.pull {
		moved[k] = v
	}
	moved["baseRefOid"] = headA
	f.recheck = moved
	if r := f.evaluate(t, headA); r.Gates.MergeState != (Gate{Fail, "base_changed"}) || !r.BaseTipMoved {
		t.Fatalf("tip move: %+v %v", r.Gates.MergeState, r.BaseTipMoved)
	}
	moved["baseRefName"] = "develop"
	if r := f.evaluate(t, headA); r.Gates.MergeState != (Gate{Fail, "base_changed"}) || r.BaseTipMoved {
		t.Fatalf("ref change: %+v %v", r.Gates.MergeState, r.BaseTipMoved)
	}
}

func TestTargetNodeIDs(t *testing.T) {
	f := newFixture()
	for _, tc := range []struct {
		repo, pull string
		want       string
	}{{"REPO_test", "PR_test", "head_verified"}, {"REPO_other", "PR_test", "pull_request_changed"}, {"REPO_test", "PR_other", "pull_request_changed"}, {"", "", "head_verified"}} {
		r := EvaluateObserved(t.Context(), func(ctx context.Context, method, path string, q url.Values, body any) (int, http.Header, []byte, error) {
			switch method + " " + path {
			case "POST /graphql":
				p := f.pull
				if _, ok := p["reviewThreads"]; !ok {
					p["reviewThreads"] = threadList(0, false, nil)
				}
				return reply(graph("Acme/Project", p))
			case "GET /repos/acme/project/pulls/7/reviews":
				return reply(f.reviews)
			case "GET /repos/acme/project/commits/" + headA + "/check-runs":
				return reply(fields{"total_count": len(f.runs), "check_runs": f.runs})
			case "GET /repos/acme/project/commits/" + headA + "/status":
				return reply(fields{"total_count": 0, "sha": headA, "statuses": []fields{}})
			}
			t.Fatalf("unexpected %s %s", method, path)
			return 0, nil, nil, nil
		}, Target{Repo: "acme/project", Number: 7, ExpectedHead: headA, RepoNode: tc.repo, PullNode: tc.pull}, nil, nil)
		if r.Gates.Head.Reason != tc.want {
			t.Errorf("%s/%s: %+v", tc.repo, tc.pull, r.Gates.Head)
		}
	}
	threads := threadPull(headA, "main", headB, threadList(0, false, nil))
	for _, target := range []Target{{RepoNode: "REPO_other"}, {PullNode: "PR_other"}} {
		target.Repo, target.Number, target.ExpectedHead, target.ExpectedBase = "acme/project", 7, headA, "main"
		if _, read := listThreads(t, []fields{threads}, target); read != ThreadsChanged {
			t.Errorf("%+v: %v", target, read)
		}
	}
}

// With a target's node IDs, a closed or merged reply for another pull request is never reported
// to the closure observer, and every page's mismatch is definite: another repository or pull
// request, or another base ref, on a later thread page or in the recheck, whatever an earlier
// page's tip move showed.
func TestBoundTargetMismatchIsTerminal(t *testing.T) {
	target := Target{Repo: "acme/project", Number: 7, ExpectedHead: headA, ExpectedBase: "main", RepoNode: "REPO_test", PullNode: "PR_test"}
	evaluate := func(pages []fields, recheck fields) (Result, []string) {
		var observed []string
		n := 0
		r := EvaluateObserved(t.Context(), func(_ context.Context, method, path string, _ url.Values, body any) (int, http.Header, []byte, error) {
			switch method + " " + path {
			case "POST /graphql":
				if body.(map[string]any)["query"] == pullQuery {
					return reply(graph("Acme/Project", recheck))
				}
				n++
				return reply(graph("Acme/Project", pages[n-1]))
			case "GET /repos/acme/project/pulls/7/reviews":
				return reply([]fields{})
			case "GET /repos/acme/project/commits/" + headA + "/check-runs":
				return reply(fields{"total_count": 0, "check_runs": []fields{}})
			case "GET /repos/acme/project/commits/" + headA + "/status":
				return reply(fields{"total_count": 0, "sha": headA, "statuses": []fields{}})
			}
			t.Fatalf("unexpected %s %s", method, path)
			return 0, nil, nil, nil
		}, target, nil, func(state string) { observed = append(observed, state) })
		return r, observed
	}
	page := func(id, baseRef, baseOID, state string, more bool) fields {
		p := newFixture().pull
		p["id"], p["baseRefName"], p["baseRefOid"], p["state"] = id, baseRef, baseOID, state
		cursor := any(nil)
		if more {
			cursor = "c1"
		}
		total := 1
		if more {
			total = 2
		}
		p["reviewThreads"] = threadList(total, more, cursor, thread("PRRT_"+id+baseOID[:1], true, false, "User", "someone"))
		return p
	}
	ok := page("PR_test", "main", headB, "OPEN", false)
	for _, tc := range []struct {
		name     string
		pages    []fields
		recheck  fields
		changed  string
		tipMoved bool
		observed int
	}{
		{"merged reply for another pull request", []fields{page("PR_other", "main", headB, "MERGED", false)}, ok, "pull_request", false, 0},
		{"another pull request on a later page", []fields{page("PR_test", "main", headB, "OPEN", true), page("PR_other", "main", headB, "OPEN", false)}, ok, "pull_request", false, 0},
		{"another base ref on a later page", []fields{page("PR_test", "main", headB, "OPEN", true), page("PR_test", "develop", headB, "OPEN", false)}, ok, "base_ref", false, 0},
		{"a tip move, then a retarget in the recheck", []fields{page("PR_test", "main", headB, "OPEN", true), page("PR_test", "main", headA, "OPEN", false)},
			page("PR_test", "develop", headA, "OPEN", false), "base_ref", true, 0},
		{"a tip move only", []fields{page("PR_test", "main", headB, "OPEN", true), page("PR_test", "main", headA, "OPEN", false)}, ok, "", true, 0},
		{"merged reply for the target", []fields{page("PR_test", "main", headB, "MERGED", false)}, ok, "", false, 1},
	} {
		r, observed := evaluate(tc.pages, tc.recheck)
		if r.Changed != tc.changed || r.BaseTipMoved != tc.tipMoved || len(observed) != tc.observed {
			t.Errorf("%s: changed %q, tip moved %v, observed %v, gates %+v", tc.name, r.Changed, r.BaseTipMoved, observed, r.Gates)
		}
	}
	// A later thread-listing page for another pull request is definite too.
	first := threadPull(headA, "main", headB, threadList(2, true, "c1", bugbotThreadNode("PRRT_1", "a.go", 1, true, "Bot", "cursor[bot]", "x")))
	first["id"] = "PR_test"
	second := threadPull(headA, "main", headB, threadList(2, false, nil, bugbotThreadNode("PRRT_2", "b.go", 1, true, "Bot", "cursor[bot]", "x")))
	second["id"] = "PR_other"
	if _, read := listThreads(t, []fields{first, second}, Target{Repo: "acme/project", Number: 7, ExpectedHead: headA, ExpectedBase: "main"}); read != ThreadsChanged {
		t.Errorf("later thread page: %v", read)
	}
}

// With no node IDs in the target, as for an ordinary when-ready merge, later pages and the final
// recheck are held to the first page's IDs before a closed or merged state is reported. A page
// whose head and base tip both moved is a moved head, not a tip move, and a closed thread-listing
// page with another base ref is a base ref change.
func TestLaterPagesBoundToTheFirst(t *testing.T) {
	run := func(pages []fields, recheck fields) (Result, []string) {
		var observed []string
		n := 0
		r := EvaluateObserved(t.Context(), func(_ context.Context, method, path string, _ url.Values, body any) (int, http.Header, []byte, error) {
			switch method + " " + path {
			case "POST /graphql":
				if body.(map[string]any)["query"] == pullQuery {
					return reply(graph("Acme/Project", recheck))
				}
				n++
				return reply(graph("Acme/Project", pages[n-1]))
			case "GET /repos/acme/project/pulls/7/reviews":
				return reply([]fields{})
			case "GET /repos/acme/project/commits/" + headA + "/check-runs":
				return reply(fields{"total_count": 0, "check_runs": []fields{}})
			case "GET /repos/acme/project/commits/" + headA + "/status":
				return reply(fields{"total_count": 0, "sha": headA, "statuses": []fields{}})
			}
			t.Fatalf("unexpected %s %s", method, path)
			return 0, nil, nil, nil
		}, Target{Repo: "acme/project", Number: 7, ExpectedHead: headA, ExpectedBase: "main"}, nil, func(state string) { observed = append(observed, state) })
		return r, observed
	}
	page := func(id, head, baseOID, state string, more bool) fields {
		p := newFixture().pull
		p["id"], p["headRefOid"], p["baseRefOid"], p["state"] = id, head, baseOID, state
		total, cursor := 1, any(nil)
		if more {
			total, cursor = 2, "c1"
		}
		p["reviewThreads"] = threadList(total, more, cursor, thread("PRRT_"+head[:1]+baseOID[:1], true, false, "User", "someone"))
		return p
	}
	open := page("PR_test", headA, headB, "OPEN", false)
	if r, observed := run([]fields{page("PR_test", headA, headB, "OPEN", true), page("PR_other", headA, headB, "MERGED", false)}, open); len(observed) != 0 ||
		r.Gates.BugbotThreads.Reason != "bugbot_threads_unavailable" || r.Changed != "pull_request" {
		t.Errorf("later page: observed %v, %+v", observed, r)
	}
	if r, observed := run([]fields{open}, page("PR_other", headA, headB, "MERGED", false)); len(observed) != 0 || r.Gates.Head.Reason != "pull_request_changed" {
		t.Errorf("recheck: observed %v, %+v", observed, r.Gates.Head)
	}
	if r, _ := run([]fields{page("PR_test", headA, headB, "OPEN", true), page("PR_test", headB, headA, "OPEN", false)}, open); r.Gates.Head.Reason != "head_moved" || r.BaseTipMoved {
		t.Errorf("head and tip moved: %+v, tip %v", r.Gates.Head, r.BaseTipMoved)
	}
	closed := threadPull(headA, "develop", headB, threadList(0, false, nil))
	closed["state"] = "CLOSED"
	if _, read := listThreads(t, []fields{closed}, Target{Repo: "acme/project", Number: 7, ExpectedHead: headA, ExpectedBase: "main"}); read != ThreadsBaseChanged {
		t.Errorf("closed listing page with another base ref: %v", read)
	}
}
