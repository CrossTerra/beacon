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
			if r.BugbotNotRun != tc.notRun {
				t.Fatalf("not run %v, gate %+v", r.BugbotNotRun, r.Gates.BugbotCheck)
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
