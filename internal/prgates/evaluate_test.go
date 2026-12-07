package prgates

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const headA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const headB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

type fields = map[string]any

type fixture struct {
	pull, recheck  fields
	runs, statuses []fields
	reviews        []fields
	readOverride   Read
}

func newFixture() fixture {
	return fixture{
		pull: fields{"id": "PR_test", "number": 7, "headRefOid": headA, "baseRefOid": headB, "baseRefName": "main",
			"state": "OPEN", "isDraft": false, "mergeable": "MERGEABLE", "mergeStateStatus": "CLEAN", "reviewDecision": nil},
		runs:     []fields{run(3, "Cursor Bugbot", "cursor", "completed", "success")},
		statuses: []fields{}, reviews: []fields{},
	}
}

func run(id int, name, slug, status string, conclusion any) fields {
	return fields{"id": id, "name": name, "head_sha": headA, "app": fields{"slug": slug}, "status": status, "conclusion": conclusion}
}

func thread(id string, resolved, outdated bool, kind, login string) fields {
	return fields{"id": id, "isResolved": resolved, "isOutdated": outdated, "comments": fields{"nodes": []fields{
		{"author": fields{"__typename": kind, "login": login}, "replyTo": nil, "body": "untrusted thread text"},
	}}}
}

func threadList(total int, more bool, cursor any, nodes ...fields) fields {
	if nodes == nil {
		nodes = []fields{}
	}
	return fields{"totalCount": total, "pageInfo": fields{"hasNextPage": more, "endCursor": cursor}, "nodes": nodes}
}

func reply(v any) (int, http.Header, []byte, error) {
	b, err := json.Marshal(v)
	return http.StatusOK, nil, b, err
}

func graph(repo string, pr fields) fields {
	return fields{"data": fields{"repository": fields{"id": "REPO_test", "nameWithOwner": repo, "pullRequest": pr}}}
}

func (f fixture) evaluate(t *testing.T, expected string) Result {
	t.Helper()
	return Evaluate(t.Context(), func(ctx context.Context, method, path string, q url.Values, body any) (int, http.Header, []byte, error) {
		if f.readOverride != nil {
			if status, h, b, err := f.readOverride(ctx, method, path, q, body); status != 0 || err != nil {
				return status, h, b, err
			}
		}
		switch method + " " + path {
		case "POST /graphql":
			query := body.(map[string]any)
			vars := query["variables"].(map[string]any)
			if q != nil || vars["owner"] != "acme" || vars["repo"] != "project" || vars["number"] != int64(7) {
				t.Fatal("wrong GraphQL request")
			}
			p := f.pull
			switch query["query"] {
			case threadsQuery:
				if !strings.Contains(threadsQuery, "reviewThreads(first:") {
					t.Fatal("missing thread query")
				}
				if _, ok := p["reviewThreads"]; !ok {
					p["reviewThreads"] = threadList(0, false, nil)
				}
			case pullQuery:
				p = f.recheck
				if p == nil {
					p = f.pull
				}
			default:
				t.Fatal("unexpected GraphQL operation")
			}
			return reply(graph("Acme/Project", p))
		case "GET /repos/acme/project/pulls/7/reviews":
			return reply(f.reviews)
		case "GET /repos/acme/project/commits/" + headA + "/check-runs":
			if q.Get("filter") != "all" {
				t.Fatal("did not request all attempts")
			}
			return reply(fields{"total_count": len(f.runs), "check_runs": f.runs})
		case "GET /repos/acme/project/commits/" + headA + "/status":
			return reply(fields{"total_count": len(f.statuses), "sha": headA, "statuses": f.statuses})
		default:
			t.Fatalf("unexpected request %s %s", method, path)
			return 0, nil, nil, nil
		}
	}, Target{Repo: "acme/project", Number: 7, ExpectedHead: expected})
}

func TestMergeStates(t *testing.T) {
	for _, tt := range []struct {
		state, mergeable, mergeState string
		draft                        bool
		want                         Gate
	}{
		{"OPEN", "MERGEABLE", "CLEAN", false, Gate{Pass, "clean"}},
		{"OPEN", "MERGEABLE", "HAS_HOOKS", false, Gate{Pass, "has_hooks"}},
		{"OPEN", "MERGEABLE", "UNSTABLE", false, Gate{Fail, "unstable"}},
		{"OPEN", "MERGEABLE", "BEHIND", false, Gate{Fail, "behind"}},
		{"OPEN", "MERGEABLE", "BLOCKED", false, Gate{Fail, "blocked"}},
		{"OPEN", "MERGEABLE", "DIRTY", false, Gate{Fail, "dirty"}},
		{"OPEN", "MERGEABLE", "DRAFT", false, Gate{Fail, "draft"}},
		{"OPEN", "MERGEABLE", "CLEAN", true, Gate{Fail, "draft"}},
		{"OPEN", "UNKNOWN", "CLEAN", false, Gate{Pending, "mergeability_unknown"}},
		{"OPEN", "MERGEABLE", "UNKNOWN", false, Gate{Pending, "mergeability_unknown"}},
		{"OPEN", "CONFLICTING", "CLEAN", false, Gate{Fail, "conflicting"}},
		{"CLOSED", "MERGEABLE", "CLEAN", false, Gate{Fail, "not_open"}},
		{"MERGED", "MERGEABLE", "CLEAN", false, Gate{Fail, "not_open"}},
		{"OPEN", "MERGEABLE", "FUTURE_ENUM", false, Gate{Fail, "merge_state_unavailable"}},
	} {
		t.Run(tt.state+"/"+tt.mergeState+"/"+tt.mergeable+"/"+tt.want.Reason, func(t *testing.T) {
			f := newFixture()
			f.pull["state"], f.pull["mergeable"], f.pull["mergeStateStatus"], f.pull["isDraft"] = tt.state, tt.mergeable, tt.mergeState, tt.draft
			r := f.evaluate(t, headA)
			want := map[State]string{Pass: "ready", Fail: "blocked", Pending: "waiting"}
			if r.HeadSHA != headA || r.Gates.MergeState != tt.want || r.Verdict != want[tt.want.State] {
				t.Fatalf("%+v", r)
			}
		})
	}
}

func TestCheckGates(t *testing.T) {
	for _, tt := range []struct {
		name, verdict string
		runs          []fields
		statuses      []fields
		ci, bot       Gate
	}{
		{"superseded cancelled", "ready", []fields{run(5, "test", "actions", "completed", "success"), run(4, "test", "actions", "completed", "cancelled")}, nil,
			Gate{Pass, "checks_passed_or_skipped"}, Gate{Pass, "bugbot_check_successful"}},
		{"queued rerun supersedes green", "waiting", []fields{run(4, "test", "actions", "completed", "success"), run(5, "test", "actions", "queued", nil)}, nil,
			Gate{Pending, "checks_pending"}, Gate{Pass, "bugbot_check_successful"}},
		{"latest cancelled", "blocked", []fields{run(4, "test", "actions", "completed", "success"), run(5, "test", "actions", "completed", "cancelled")}, nil,
			Gate{Fail, "check_run_failed"}, Gate{Pass, "bugbot_check_successful"}},
		{"explicit skip", "ready", []fields{run(4, "untrusted check name", "actions", "completed", "skipped")}, nil,
			Gate{Pass, "checks_passed_or_skipped"}, Gate{Pass, "bugbot_check_successful"}},
		{"neutral isn't skipped", "blocked", []fields{run(4, "test", "actions", "completed", "neutral")}, nil,
			Gate{Fail, "check_run_failed"}, Gate{Pass, "bugbot_check_successful"}},
		{"commit status success", "ready", nil, []fields{{"context": "release", "state": "success"}},
			Gate{Pass, "checks_passed_or_skipped"}, Gate{Pass, "bugbot_check_successful"}},
		{"commit status pending", "waiting", nil, []fields{{"context": "release", "state": "pending"}},
			Gate{Pending, "checks_pending"}, Gate{Pass, "bugbot_check_successful"}},
		{"commit status failure cannot be hidden by check run", "blocked", []fields{run(4, "release", "actions", "completed", "success")}, []fields{{"context": "release", "state": "failure"}},
			Gate{Fail, "commit_status_failed"}, Gate{Pass, "bugbot_check_successful"}},
		{"bugbot skipped", "blocked", []fields{run(4, "Cursor Bugbot", "cursor", "completed", "skipped")}, nil,
			Gate{Pass, "checks_passed_or_skipped"}, Gate{Fail, "bugbot_check_not_successful"}},
		{"bugbot pending", "waiting", []fields{run(4, "Cursor Bugbot", "cursor", "in_progress", nil)}, nil,
			Gate{Pending, "checks_pending"}, Gate{Pending, "bugbot_check_pending"}},
		{"bugbot failure not hidden by impostor", "blocked", []fields{run(4, "Cursor Bugbot", "cursor", "completed", "failure"), run(5, "Cursor Bugbot", "other-app", "completed", "success")}, nil,
			Gate{Pass, "checks_passed_or_skipped"}, Gate{Fail, "bugbot_check_not_successful"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture()
			f.runs = append(f.runs, tt.runs...)
			f.statuses = append(f.statuses, tt.statuses...)
			r := f.evaluate(t, "")
			if r.Verdict != tt.verdict || r.Gates.CI != tt.ci || r.Gates.BugbotCheck != tt.bot {
				t.Fatalf("%+v", r)
			}
			b, _ := json.Marshal(r)
			if strings.Contains(string(b), "untrusted") {
				t.Fatal("leaked check name")
			}
		})
	}
	f := newFixture()
	f.runs = []fields{}
	r := f.evaluate(t, "")
	if r.Verdict != "waiting" || r.Gates.CI != (Gate{Pending, "no_checks"}) || r.Gates.BugbotCheck != (Gate{Pending, "bugbot_check_missing"}) {
		t.Fatal(r)
	}
	f.runs = []fields{run(9, "Cursor Bugbot", "other-app", "completed", "success")}
	if r := f.evaluate(t, ""); r.Verdict != "waiting" || r.Gates.CI.State != Pass || r.Gates.BugbotCheck.Reason != "bugbot_check_missing" {
		t.Fatal(r)
	}
}

func TestReviewsAndBugbotThreads(t *testing.T) {
	f := newFixture()
	f.reviews = []fields{{"id": 1, "state": "CHANGES_REQUESTED", "user": fields{"id": 99}}, {"id": 2, "state": "COMMENTED"}}
	if r := f.evaluate(t, ""); r.Verdict != "blocked" || r.Gates.Reviews.Reason != "changes_requested" {
		t.Fatal(r)
	}
	f.reviews = append(f.reviews, fields{"id": 3, "state": "APPROVED", "user": fields{"id": 99}})
	f.pull["reviewDecision"] = "CHANGES_REQUESTED"
	if r := f.evaluate(t, ""); r.Verdict != "blocked" || r.Gates.Reviews.Reason != "changes_requested" {
		t.Fatal(r)
	}
	f.pull["reviewDecision"] = nil
	f.pull["reviewThreads"] = threadList(2, true, "second-page",
		thread("resolved", true, false, "Bot", "cursor"))
	two := newFixture().pull
	two["reviewThreads"] = threadList(2, false, nil, thread("outdated", false, true, "Bot", "cursor[bot]"))
	f.readOverride = func(_ context.Context, _, path string, _ url.Values, body any) (int, http.Header, []byte, error) {
		if path == GraphQLPath {
			v := body.(map[string]any)["variables"].(map[string]any)
			if cursor, _ := v["after"].(*string); cursor != nil && *cursor == "second-page" {
				return reply(graph("acme/project", two))
			}
		}
		return 0, nil, nil, nil
	}
	if r := f.evaluate(t, ""); r.Verdict != "blocked" || r.Gates.BugbotThreads.Reason != "bugbot_thread_unresolved" || r.Gates.BugbotCheck.State != Pass {
		t.Fatal(r)
	}
	two["reviewThreads"] = threadList(2, false, nil, thread("other", false, true, "User", "cursor"))
	if r := f.evaluate(t, ""); r.Verdict != "ready" {
		t.Fatal(r)
	}
}

func TestHeadPinAndRecheck(t *testing.T) {
	f := newFixture()
	if r := f.evaluate(t, headB); r.Verdict != "blocked" || r.HeadSHA != headA || r.Gates.Head.Reason != "head_moved" || r.Gates.CI.Reason != "not_evaluated" {
		t.Fatal(r)
	}
	f.recheck = newFixture().pull
	f.recheck["headRefOid"] = headB
	if r := f.evaluate(t, headA); r.Verdict != "blocked" || r.HeadSHA != headA || r.Gates.Head.Reason != "head_moved" {
		t.Fatal(r)
	}
	f.recheck["headRefOid"], f.recheck["baseRefOid"] = headA, headA
	if r := f.evaluate(t, headA); r.Verdict != "blocked" || r.Gates.MergeState.Reason != "base_changed" {
		t.Fatal(r)
	}
}

func TestHostileGitHubReplies(t *testing.T) {
	for _, tt := range []struct {
		name, path, body, reason string
	}{
		{"malformed", GraphQLPath, `{"secret":`, "pull_request_unavailable"},
		{"oversized", GraphQLPath, strings.Repeat("x", maxBody+1), "pull_request_unavailable"},
		{"duplicate fields", GraphQLPath, `{"data":null,"data":{}}`, "pull_request_unavailable"},
		{"wrong PR", GraphQLPath, `{"data":{"repository":{"id":"repo","nameWithOwner":"acme/project","pullRequest":{"number":2}}}}`, "pull_request_unavailable"},
		{"wrong check head", "/check-runs", `{"total_count":1,"check_runs":[{"id":5,"name":"test","head_sha":"` + headB + `","status":"completed","conclusion":"success"}]}`, "check_runs_unavailable"},
		{"partial check list", "/check-runs", `{"total_count":1,"check_runs":[]}`, "check_runs_unavailable"},
		{"ambiguous Bugbot app", "/check-runs", `{"total_count":1,"check_runs":[{"id":5,"name":"Cursor Bugbot","head_sha":"` + headA + `","status":"completed","conclusion":"success"}]}`, "check_runs_unavailable"},
		{"wrong status head", "/status", `{"total_count":0,"sha":"` + headB + `","statuses":[]}`, "commit_statuses_unavailable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture()
			f.readOverride = func(_ context.Context, _, path string, _ url.Values, _ any) (int, http.Header, []byte, error) {
				if strings.HasSuffix(path, tt.path) {
					return 200, nil, []byte(tt.body), nil
				}
				return 0, nil, nil, nil
			}
			r := f.evaluate(t, "")
			if r.Verdict != "blocked" || (r.Gates.Head.Reason != tt.reason && r.Gates.CI.Reason != tt.reason) {
				t.Fatal(r)
			}
		})
	}
	f := newFixture()
	f.readOverride = func(_ context.Context, _, path string, _ url.Values, body any) (int, http.Header, []byte, error) {
		if path == GraphQLPath && body.(map[string]any)["query"] == threadsQuery {
			r := graph("acme/project", f.pull)
			r["errors"] = []fields{{"message": "do not surface this text"}}
			return reply(r)
		}
		return 0, nil, nil, nil
	}
	if r := f.evaluate(t, ""); r.Gates.Head.Reason != "pull_request_unavailable" || r.Verdict != "blocked" {
		t.Fatal(r)
	}
}

func TestPagingIsBoundedAndUsesOnlyDeclaredPaths(t *testing.T) {
	f := newFixture()
	var pages int
	f.readOverride = func(_ context.Context, method, path string, q url.Values, _ any) (int, http.Header, []byte, error) {
		if method == "GET" && strings.HasSuffix(path, "/reviews") {
			pages++
			if q.Get("per_page") != "100" || path != "/repos/acme/project/pulls/7/reviews" {
				t.Fatal("unexpected pagination path")
			}
			return 200, http.Header{"Link": {`<https://not-github.invalid/steal>; rel="next"`}}, []byte(`[]`), nil
		}
		return 0, nil, nil, nil
	}
	if r := f.evaluate(t, ""); r.Gates.Reviews.Reason != "reviews_unavailable" || r.Verdict != "blocked" || pages != pageLimit {
		t.Fatalf("%+v, %d pages", r, pages)
	}
}
