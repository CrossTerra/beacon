package actionexec

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
)

// fakeGates is what the fake GitHub reports at the pull request's head. The zero values are a
// green head: one passing CI check, a successful Bugbot run, no review and no thread.
type fakeGates struct {
	ci         func(head string) (status, conclusion string) // the "build" check run; nil passes
	bugbot     func(head string) []fakeBugbot                // Bugbot's runs; nil is one success from "cursor"
	statuses   []approval.Object                             // commit statuses
	mergeState string                                        // GraphQL mergeStateStatus
	conflict   bool                                          // GraphQL mergeable CONFLICTING
	decision   string                                        // GraphQL reviewDecision; "" is null
	reviews    []approval.Object                             // REST reviews
	threads    []fakeThread
	baseSHA    string
	private    bool // the read token cannot read check runs: Actions runs and the rollup stand in
	// graphQL can answer a GraphQL query instead of the fake.
	graphQL func(query string, variables map[string]any) (*http.Response, bool)
}

type fakeBugbot struct{ app, status, conclusion string }

type fakeThread struct {
	id, path, body, login, kind string
	line                        int64
	resolved                    bool
}

func (f *loopFixture) gates() fakeGates {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gh
}

// setGates changes the fake GitHub's gates.
func (f *loopFixture) setGates(change func(*fakeGates)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(&f.gh)
}

// github is the fake GitHub. The read token may make GETs and GraphQL queries; the write token
// may do so, and merge, only once the test allows it. Any other request, including a GraphQL
// mutation, fails the test.
func (f *loopFixture) github(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	auth := r.Header.Get("Authorization")
	path := strings.ToLower(r.URL.EscapedPath())
	write := auth == "Bearer fixture-sealed" && f.allowWrite
	var query string
	var variables map[string]any
	if r.Method == http.MethodPost && path == "/graphql" && r.Body != nil {
		var payload struct {
			Query     string
			Variables map[string]any
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &payload)
		query, variables = payload.Query, payload.Variables
	}
	read := r.Method == http.MethodGet || r.Method == http.MethodPost && path == "/graphql" && strings.HasPrefix(query, "query ")
	merge := r.Method == http.MethodPut && path == "/repos/acme/project/pulls/42/merge"
	if !(auth == "Bearer fixture-read" && read || write && (read || merge)) {
		f.writes = append(f.writes, r.Method+" "+path)
		f.mu.Unlock()
		f.t.Errorf("unexpected %s %s with %q", r.Method, path, auth)
		return jsonReply(403, nil), nil
	}
	f.reads = append(f.reads, path)
	onRead := f.onRead
	f.mu.Unlock()
	if onRead != nil {
		onRead(r)
	}
	f.mu.Lock()
	remote, base, gh := f.remote, f.base, f.gh
	if merge {
		f.merges = append(f.merges, remote)
		f.prState, f.merged = "closed", true
	}
	f.mu.Unlock()
	if merge {
		return jsonReply(200, approval.Object{"merged": true, "sha": strings.Repeat("9", 40)}), nil
	}
	project := approval.Object{"id": int64(456), "node_id": f.repoNode, "full_name": "Acme/Project", "private": gh.private}
	repo := approval.Object{"id": int64(789), "node_id": "R_kgDOCreated", "full_name": "Acme/Created"}
	commit := "/repos/acme/project/commits/" + remote
	switch {
	case path == "/user":
		return jsonReply(200, githubUser{ID: f.userID, Type: "User", Login: "fixture-writer"}), nil
	case path == "/repos/acme/project":
		return jsonReply(200, project), nil
	case path == "/repos/acme/created":
		return jsonReply(200, repo), nil
	case path == "/repos/acme/project/pulls/42":
		return jsonReply(200, approval.Object{"number": int64(42), "node_id": f.prNode, "state": f.prState, "merged": f.merged, "draft": f.draft,
			"mergeable": true, "mergeable_state": strings.ToLower(gh.mergeState), "title": "Fixture title",
			"base": approval.Object{"ref": base, "sha": gh.baseSHA, "repo": project},
			"head": approval.Object{"ref": "feature/loop", "sha": remote, "repo": project}}), nil
	case strings.HasPrefix(path, "/repos/acme/project/compare/"):
		base, head, _ := strings.Cut(path[strings.LastIndex(path, "/")+1:], "...")
		return f.compare(base, head), nil
	case path == "/repos/acme/project/pulls/42/reviews":
		reviews := gh.reviews
		if reviews == nil {
			reviews = []approval.Object{}
		}
		return jsonReply(200, reviews), nil
	case path == commit+"/check-runs":
		if gh.private {
			return jsonReply(403, approval.Object{"message": "Resource not accessible by personal access token"}), nil
		}
		runs := f.checkRuns(gh, remote)
		return jsonReply(200, approval.Object{"total_count": len(runs), "check_runs": runs}), nil
	case path == commit+"/status":
		statuses := gh.statuses
		if statuses == nil {
			statuses = []approval.Object{}
		}
		return jsonReply(200, approval.Object{"total_count": len(statuses), "sha": remote, "statuses": statuses}), nil
	case path == "/repos/acme/project/actions/runs":
		status, conclusion := f.ci(gh, remote)
		run := approval.Object{"id": int64(20), "workflow_id": int64(2), "name": "build", "run_number": int64(1), "run_attempt": int64(1),
			"run_started_at": "2026-12-14T11:00:00Z", "head_sha": remote, "status": status, "html_url": "https://github.com/Acme/Project/actions/runs/20"}
		if conclusion != "" {
			run["conclusion"] = conclusion
		}
		return jsonReply(200, approval.Object{"total_count": 1, "workflow_runs": []any{run}}), nil
	case path == "/repos/acme/project/rules/branches/main", path == "/repos/acme/project/branches/main":
		return jsonReply(404, approval.Object{"message": "Not Found"}), nil
	case path == "/graphql":
		if gh.graphQL != nil {
			if res, ok := gh.graphQL(query, variables); ok {
				return res, nil
			}
		}
		return f.graphQL(gh, query, remote, base), nil
	}
	f.t.Errorf("unexpected read %s", path)
	return jsonReply(404, nil), nil
}

func (f *loopFixture) ci(gh fakeGates, head string) (string, string) {
	if gh.ci == nil {
		return "completed", "success"
	}
	return gh.ci(head)
}

func (f *loopFixture) bugbots(gh fakeGates, head string) []fakeBugbot {
	if gh.bugbot == nil {
		return []fakeBugbot{{"cursor", "completed", "success"}}
	}
	return gh.bugbot(head)
}

func (f *loopFixture) checkRuns(gh fakeGates, head string) []any {
	status, conclusion := f.ci(gh, head)
	build := approval.Object{"id": int64(1), "name": "build", "head_sha": head, "status": status, "app": approval.Object{"id": int64(3), "slug": "github-actions"},
		"html_url": "https://github.com/Acme/Project/runs/1"}
	if conclusion != "" {
		build["conclusion"] = conclusion
	}
	runs := []any{build}
	for i, b := range f.bugbots(gh, head) {
		run := approval.Object{"id": int64(10 + i), "name": "Cursor Bugbot", "head_sha": head, "status": b.status,
			"app": approval.Object{"id": int64(20 + i), "slug": b.app}}
		if b.conclusion != "" {
			run["conclusion"] = b.conclusion
		}
		runs = append(runs, run)
	}
	return runs
}

// graphQL answers the pull request, thread and rollup queries from the fake's state.
func (f *loopFixture) graphQL(gh fakeGates, query, head, base string) *http.Response {
	f.mu.Lock()
	state, draft := strings.ToUpper(f.prState), f.draft
	if f.merged {
		state = "MERGED"
	}
	prNode := f.prNode
	f.mu.Unlock()
	if strings.HasPrefix(query, "query BeaconBugbotRollup(") {
		var nodes []any
		for i, b := range f.bugbots(gh, head) {
			node := approval.Object{"__typename": "CheckRun", "id": fmt.Sprintf("CR_%d", i), "name": "Cursor Bugbot", "status": strings.ToUpper(b.status),
				"checkSuite": approval.Object{"app": approval.Object{"id": fmt.Sprintf("A_%d", i), "slug": b.app}, "commit": approval.Object{"oid": head}}}
			node["conclusion"] = nil
			if b.conclusion != "" {
				node["conclusion"] = strings.ToUpper(b.conclusion)
			}
			nodes = append(nodes, node)
		}
		if nodes == nil {
			nodes = []any{}
		}
		return jsonReply(200, approval.Object{"data": approval.Object{"repository": approval.Object{"nameWithOwner": "Acme/Project",
			"object": approval.Object{"oid": head, "statusCheckRollup": approval.Object{"contexts": approval.Object{"totalCount": len(nodes),
				"pageInfo": approval.Object{"hasNextPage": false}, "nodes": nodes}}}}}})
	}
	mergeable := "MERGEABLE"
	if gh.conflict {
		mergeable = "CONFLICTING"
	}
	var decision any
	if gh.decision != "" {
		decision = gh.decision
	}
	pull := approval.Object{"id": prNode, "number": int64(42), "headRefOid": head, "baseRefOid": gh.baseSHA, "baseRefName": base,
		"state": state, "isDraft": draft, "mergeable": mergeable, "mergeStateStatus": gh.mergeState, "reviewDecision": decision}
	threads := []any{}
	for _, t := range gh.threads {
		comment := approval.Object{"body": t.body, "author": approval.Object{"__typename": t.kind, "login": t.login}, "replyTo": nil}
		node := approval.Object{"id": t.id, "isResolved": t.resolved, "path": t.path, "line": t.line, "originalLine": t.line,
			"comments": approval.Object{"nodes": []any{comment}}}
		threads = append(threads, node)
	}
	if strings.Contains(query, "reviewThreads") {
		pull["reviewThreads"] = approval.Object{"totalCount": len(threads), "pageInfo": approval.Object{"hasNextPage": false}, "nodes": threads}
	}
	return jsonReply(200, approval.Object{"data": approval.Object{"repository": approval.Object{"id": f.repoNode, "nameWithOwner": "Acme/Project", "pullRequest": pull}}})
}

// compare answers GitHub's comparison from the fixture's own commits, with the files it changes.
func (f *loopFixture) compare(base, head string) *http.Response {
	git := func(args ...string) (string, error) {
		cmd := exec.CommandContext(f.t.Context(), f.gitPath, args...)
		cmd.Dir = f.checkout
		cmd.Env = []string{"HOME=" + f.home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		out, err := cmd.Output()
		return string(out), err
	}
	out, err := git("rev-list", "--left-right", "--count", base+"..."+head)
	if err != nil {
		return jsonReply(404, nil)
	}
	var behind, ahead int64
	if _, err := fmt.Sscan(out, &behind, &ahead); err != nil {
		return jsonReply(500, nil)
	}
	status := map[[2]bool]string{{false, false}: "identical", {true, false}: "ahead", {false, true}: "behind", {true, true}: "diverged"}[[2]bool{ahead > 0, behind > 0}]
	files := []any{}
	if names, err := git("diff", "--name-only", base+"..."+head); err == nil {
		for _, name := range strings.Fields(names) {
			files = append(files, approval.Object{"filename": name})
		}
	}
	return jsonReply(200, approval.Object{"status": status, "ahead_by": ahead, "behind_by": behind, "total_commits": ahead, "files": files})
}

// advanceToGates advances a loop until it waits at its gates on a pending check, then stops the
// advance there, as a service stopping would: the loop stays running at the approved head.
func (f *loopFixture) advanceToGates(j *approval.Journal, id string) {
	f.t.Helper()
	ci := f.gates().ci
	f.setGates(func(g *fakeGates) { g.ci = func(string) (string, string) { return "in_progress", "" } })
	ctx, stop := context.WithCancel(f.t.Context())
	defer stop()
	f.mu.Lock()
	f.onRead = func(r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/check-runs") && f.view(j, id).LoopState.Phase == "gates" {
			stop()
		}
	}
	f.mu.Unlock()
	checkWorktreeFixture(f.t, f.h.Advance(ctx, id))
	f.mu.Lock()
	f.onRead = nil
	f.mu.Unlock()
	f.setGates(func(g *fakeGates) { g.ci = ci })
	if v := f.view(j, id); v.Status != approval.LoopRunning || v.LoopState.Phase != "gates" {
		f.t.Fatalf("not waiting at the gates: %s %+v", v.Status, v.LoopState)
	}
}
