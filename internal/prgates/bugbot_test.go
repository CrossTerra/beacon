package prgates

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestBugbotRollupRequiresCompleteAppPinnedResult(t *testing.T) {
	for _, tc := range []struct {
		name, oid, runOID, slug, status string
		conclusion                      any
		want                            Gate
		access                          RollupRead
	}{
		{"neutral", headA, headA, "cursor", "COMPLETED", "NEUTRAL", Gate{Fail, "bugbot_check_not_successful"}, RollupComplete},
		{"skipped", headA, headA, "cursor", "COMPLETED", "SKIPPED", Gate{Fail, "bugbot_check_not_successful"}, RollupComplete},
		{"pending", headA, headA, "cursor-bugbot", "IN_PROGRESS", nil, Gate{Pending, "bugbot_check_pending"}, RollupComplete},
		{"wrong app", headA, headA, "other-app", "COMPLETED", "SUCCESS", bugbotUnreadable(), RollupAbsent},
		{"wrong commit", headB, headA, "cursor", "COMPLETED", "SUCCESS", bugbotUnreadable(), RollupIncomplete},
		{"wrong suite commit", headA, headB, "cursor", "COMPLETED", "SUCCESS", bugbotUnreadable(), RollupIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, access, _ := BugbotRollup(t.Context(), func(_ context.Context, method, path string, _ url.Values, body any) (int, http.Header, []byte, error) {
				v := body.(map[string]any)["variables"].(map[string]any)
				if method != "POST" || path != GraphQLPath || v["head"] != headA {
					t.Fatal("wrong pinned query")
				}
				node := fields{"__typename": "CheckRun", "id": "check", "name": "Cursor Bugbot", "status": tc.status, "conclusion": tc.conclusion,
					"checkSuite": fields{"app": fields{"id": "app", "slug": tc.slug}, "commit": fields{"oid": tc.runOID}}}
				object := fields{"oid": tc.oid, "statusCheckRollup": fields{"contexts": threadList(1, false, nil, node)}}
				return reply(fields{"data": fields{"repository": fields{"nameWithOwner": "Fixture/Project", "object": object}}})
			}, "fixture/project", headA)
			if g != tc.want || access != tc.access {
				t.Fatalf("got %+v, rollup access %v; want %+v, %v", g, access, tc.want, tc.access)
			}
		})
	}
}

// The DEC-88 review fallback keeps its classification. Withheld check-run nodes
// are classified separately so a private when-ready review can defer them.
func TestBugbotRollupAbsenceMustBeExplicit(t *testing.T) {
	object := func(fields string) string {
		return `{"data":{"repository":{"nameWithOwner":"fixture/project","object":{` + fields + `}}}`
	}
	contexts := func(nodes string, errors string) string {
		return object(`"oid":"`+headA+`","statusCheckRollup":{"contexts":{"totalCount":2,"pageInfo":{"hasNextPage":false,"endCursor":"c"},"nodes":`+nodes+`}}`) + errors + `}`
	}
	const refused = `,"errors":[{"type":"FORBIDDEN","path":["repository","object","statusCheckRollup","contexts","nodes",0]}]`
	const status = `{"__typename":"StatusContext"}`
	for _, tc := range []struct {
		name, reply string
		status      int
		err         error
		want        RollupRead
		explicit    bool
	}{
		{"null rollup", object(`"oid":"`+headA+`","statusCheckRollup":null`) + `}`, 200, nil, RollupAbsent, true},
		{"null rollup refused", object(`"oid":"`+headA+`","statusCheckRollup":null`) + `,"errors":[{"type":"FORBIDDEN"}]}`, 200, nil, RollupForbidden, true},
		{"omitted rollup", object(`"oid":"`+headA+`"`) + `}`, 200, nil, RollupAbsent, false},
		{"omitted rollup with refusal", object(`"oid":"`+headA+`"`) + `,"errors":[{"type":"FORBIDDEN"}]}`, 200, nil, RollupForbidden, false},
		{"rollup on another commit", object(`"oid":"`+headB+`","statusCheckRollup":null`) + `}`, 200, nil, RollupIncomplete, false},
		{"null object", `{"data":{"repository":{"nameWithOwner":"fixture/project","object":null}}}`, 200, nil, RollupAbsent, true},
		{"omitted object", `{"data":{"repository":{"nameWithOwner":"fixture/project"}}}`, 200, nil, RollupAbsent, false},
		{"other repository", `{"data":{"repository":{"nameWithOwner":"fixture/other","object":null}}}`, 200, nil, RollupIncomplete, false},
		{"null repository refused", `{"data":{"repository":null},"errors":[{"type":"NOT_FOUND"}]}`, 200, nil, RollupAbsent, true},
		{"null repository unexplained", `{"data":{"repository":null}}`, 200, nil, RollupAbsent, false},
		{"null data refused", `{"data":null,"errors":[{"type":"FORBIDDEN"}]}`, 200, nil, RollupForbidden, true},
		{"omitted data refused", `{"errors":[{"type":"FORBIDDEN"}]}`, 200, nil, RollupForbidden, false},
		{"null data throttled", `{"data":null,"errors":[{"type":"RATE_LIMITED"}]}`, 200, nil, RollupIncomplete, false},
		{"empty reply", `{}`, 200, nil, RollupUnrecognised, false},
		{"not a GraphQL reply", `{"message":"upstream unavailable"}`, 200, nil, RollupUnrecognised, false},
		{"GraphQL reply with another member", `{"data":{},"message":"upstream unavailable"}`, 200, nil, RollupUnrecognised, false},
		{"GraphQL reply with extensions", `{"data":{},"extensions":{}}`, 200, nil, RollupAbsent, false},
		{"omitted repository", `{"data":{}}`, 200, nil, RollupAbsent, false},
		{"unrecognised HTTP 403", `{"message":"You have exceeded a secondary rate limit."}`, 403, nil, RollupAbsent, false},
		{"HTTP 404", `{"message":"Not Found"}`, 404, nil, RollupAbsent, false},
		{"recognised HTTP 403", `{"message":"Resource not accessible by personal access token"}`, 403, ErrBugbotRollupForbidden, RollupForbidden, true},
		{"null check-run nodes refused", contexts(`[null,`+status+`]`, refused), 200, nil, RollupNodesRefused, false},
		{"null check-run nodes", contexts(`[null,`+status+`]`, ""), 200, nil, RollupNodesRefused, false},
		{"null connection refused", object(`"oid":"`+headA+`","statusCheckRollup":{"contexts":null}`) + refused + `}`, 200, nil, RollupIncomplete, false},
		{"refused nodes with an inconsistent count", strings.Replace(contexts(`[null,`+status+`]`, refused), `"totalCount":2`, `"totalCount":3`, 1), 200, nil, RollupIncomplete, false},
		{"refused nodes on another commit", strings.Replace(contexts(`[null,`+status+`]`, refused), headA, headB, 1), 200, nil, RollupIncomplete, false},
		{"throttled nodes", contexts(`[null,`+status+`]`, `,"errors":[{"type":"RATE_LIMITED"}]`), 200, nil, RollupIncomplete, false},
		{"unrecognised node error", contexts(`[null,`+status+`]`, `,"errors":[{"type":"FORBIDDEN"},{"type":"INTERNAL"}]`), 200, nil, RollupIncomplete, false},
		{"status contexts only", contexts(`[`+status+`,`+status+`]`, ""), 200, nil, RollupAbsent, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, got, explicit := BugbotRollup(t.Context(), func(context.Context, string, string, url.Values, any) (int, http.Header, []byte, error) {
				return tc.status, nil, []byte(tc.reply), tc.err
			}, "fixture/project", headA)
			if got != tc.want || explicit != tc.explicit {
				t.Fatalf("got %v (explicit %t), want %v (explicit %t)", got, explicit, tc.want, tc.explicit)
			}
		})
	}
}

// Withheld check-run nodes never hide a visible pending or failed Bugbot run or
// an incomplete page set.
func TestBugbotRollupWithheldNodesInspectEveryPage(t *testing.T) {
	const refused = `,"errors":[{"type":"FORBIDDEN","path":["repository","object","statusCheckRollup","contexts","nodes",0]}]`
	bugbot := func(id, status, conclusion string) string {
		return `{"__typename":"CheckRun","id":"` + id + `","name":"Cursor Bugbot","status":"` + status + `","conclusion":` + conclusion +
			`,"checkSuite":{"app":{"id":"app","slug":"cursor"},"commit":{"oid":"` + headA + `"}}}`
	}
	page := func(total int, next bool, cursor, nodes, errors string) string {
		end := "null"
		if cursor != "" {
			end = `"` + cursor + `"`
		}
		return `{"data":{"repository":{"nameWithOwner":"fixture/project","object":{"oid":"` + headA + `","statusCheckRollup":{"contexts":{"totalCount":` +
			strconv.Itoa(total) + `,"pageInfo":{"hasNextPage":` + strconv.FormatBool(next) + `,"endCursor":` + end + `},"nodes":[` + nodes + `]}}}}}` + errors + `}`
	}
	failed, pending, passed := bugbot("b1", "COMPLETED", `"FAILURE"`), bugbot("b1", "IN_PROGRESS", "null"), bugbot("b1", "COMPLETED", `"SUCCESS"`)
	for _, tc := range []struct {
		name  string
		pages []string
		gate  Gate
		want  RollupRead
	}{
		{"failed run after a null node", []string{page(2, false, "c", "null,"+failed, "")}, Gate{Fail, "bugbot_check_not_successful"}, RollupComplete},
		{"failed run with a refusal", []string{page(2, false, "c", failed+",null", refused)}, Gate{Fail, "bugbot_check_not_successful"}, RollupComplete},
		{"pending run after a null node", []string{page(2, false, "c", "null,"+pending, "")}, Gate{Pending, "bugbot_check_pending"}, RollupComplete},
		{"passed run beside a null node", []string{page(2, false, "c", "null,"+passed, refused)}, bugbotUnreadable(), RollupNodesRefused},
		{"failed run on a later page", []string{page(101, true, "c1", "null"+strings.Repeat(`,{"__typename":"StatusContext"}`, 99), refused),
			page(101, false, "c2", failed, "")}, Gate{Fail, "bugbot_check_not_successful"}, RollupComplete},
		{"missing next cursor", []string{page(101, true, "", "null"+strings.Repeat(`,{"__typename":"StatusContext"}`, 99), refused)}, bugbotUnreadable(), RollupIncomplete},
		{"repeated next cursor", []string{page(201, true, "c1", "null"+strings.Repeat(`,{"__typename":"StatusContext"}`, 99), refused),
			page(201, true, "c1", strings.TrimPrefix(strings.Repeat(`,{"__typename":"StatusContext"}`, 100), ","), "")}, bugbotUnreadable(), RollupIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			gate, got, _ := BugbotRollup(t.Context(), func(context.Context, string, string, url.Values, any) (int, http.Header, []byte, error) {
				if n >= len(tc.pages) {
					t.Fatal("read past the fixture pages")
				}
				n++
				return 200, nil, []byte(tc.pages[n-1]), nil
			}, "fixture/project", headA)
			if gate != tc.gate || got != tc.want {
				t.Fatalf("got %+v, %v; want %+v, %v", gate, got, tc.gate, tc.want)
			}
		})
	}
}

func TestBugbotCheckRunsJudgesOnlyThePinnedBugbotRuns(t *testing.T) {
	ci := run(1, "build", "actions", "completed", "failure") // CI has its own gate
	for _, tc := range []struct {
		name string
		runs []fields
		want Gate
	}{
		{"success", []fields{ci, run(3, "Cursor Bugbot", "cursor", "completed", "success")}, Gate{Pass, "bugbot_check_successful"}},
		{"neutral", []fields{run(3, "Cursor Bugbot", "cursor", "completed", "neutral")}, Gate{Fail, "bugbot_check_not_successful"}},
		{"failure", []fields{run(3, "Cursor Bugbot", "cursor", "completed", "failure")}, Gate{Fail, "bugbot_check_not_successful"}},
		{"skipped", []fields{run(3, "Cursor Bugbot", "cursor", "completed", "skipped")}, Gate{Fail, "bugbot_check_not_successful"}},
		{"pending", []fields{run(3, "Cursor Bugbot", "cursor-bugbot", "in_progress", nil)}, Gate{Pending, "bugbot_check_pending"}},
		{"absent", []fields{ci, run(3, "Cursor Bugbot", "other-app", "completed", "success")}, Gate{Pending, "bugbot_check_missing"}},
		{"latest run per app", []fields{run(3, "Cursor Bugbot", "cursor", "completed", "failure"), run(4, "Cursor Bugbot", "cursor", "completed", "success")},
			Gate{Pass, "bugbot_check_successful"}},
		{"any app's failure wins", []fields{run(3, "Cursor Bugbot", "cursor", "completed", "success"), run(4, "Cursor Bugbot", "cursor-bugbot", "completed", "cancelled")},
			Gate{Fail, "bugbot_check_not_successful"}},
		{"any app's pending wins over success", []fields{run(4, "Cursor Bugbot", "cursor-bugbot", "queued", nil), run(3, "Cursor Bugbot", "cursor", "completed", "success")},
			Gate{Pending, "bugbot_check_pending"}},
		{"another head", []fields{fields{"id": 3, "name": "Cursor Bugbot", "head_sha": headB, "app": fields{"id": 2, "slug": "cursor"}, "status": "completed", "conclusion": "success"}},
			Gate{Fail, "check_runs_unavailable"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := BugbotCheckRuns(t.Context(), func(_ context.Context, method, path string, q url.Values, _ any) (int, http.Header, []byte, error) {
				if method != http.MethodGet || path != "/repos/fixture/project/commits/"+headA+"/check-runs" || q.Get("filter") != "all" {
					t.Fatalf("unexpected read %s %s %v", method, path, q)
				}
				return reply(fields{"total_count": len(tc.runs), "check_runs": tc.runs})
			}, "fixture/project", headA)
			if g != tc.want {
				t.Fatalf("got %+v, want %+v", g, tc.want)
			}
		})
	}
	refused := BugbotCheckRuns(t.Context(), func(context.Context, string, string, url.Values, any) (int, http.Header, []byte, error) {
		return http.StatusForbidden, nil, []byte(`{}`), ErrCheckRunsUnreadable
	}, "fixture/project", headA)
	if refused != bugbotUnreadable() {
		t.Fatalf("a definite permission refusal gave %+v", refused)
	}
	partial := BugbotCheckRuns(t.Context(), func(context.Context, string, string, url.Values, any) (int, http.Header, []byte, error) {
		return http.StatusTooManyRequests, nil, []byte(`{}`), nil
	}, "fixture/project", headA)
	if partial != (Gate{Fail, "check_runs_unavailable"}) {
		t.Fatalf("a throttled read gave %+v", partial)
	}
}

func TestBugbotReviewUsesGitHubCommitAndBotIdentity(t *testing.T) {
	const clean = "<!-- BUGBOT_REVIEW -->\n✅ Bugbot reviewed your changes and found no new issues!\n"
	for _, tc := range []struct {
		name, kind, login, head, body string
		pass                          bool
	}{
		{"clean", "Bot", "cursor[bot]", headA, clean, true},
		{"older SHA", "Bot", "cursor[bot]", headB, clean + headA, false},
		{"human", "User", "cursor[bot]", headA, clean, false},
		{"other bot", "Bot", "other[bot]", headA, clean, false},
		{"not a clean result", "Bot", "cursor[bot]", headA, "Cursor Bugbot has reviewed your changes and found 1 potential issue.", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, g := reviewsGate(t.Context(), func(context.Context, string, string, url.Values, any) (int, http.Header, []byte, error) {
				return reply([]fields{{"id": 1, "commit_id": tc.head, "state": "COMMENTED", "body": tc.body,
					"user": fields{"id": 2, "type": tc.kind, "login": tc.login}}})
			}, "/reviews", headA)
			if (g == (Gate{Pass, approval.BugbotCheckReview})) != tc.pass {
				t.Fatalf("unexpected result %+v", g)
			}
		})
	}
}
