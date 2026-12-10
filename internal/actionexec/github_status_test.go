package actionexec

import (
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/prgates"
)

func TestGitHubStatusRetiresPendingMergeFromRecheck(t *testing.T) {
	const repo = "fixture/project"
	var graphs int
	p := labelProviders(t, t.TempDir(), time.Now, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/user":
			return jsonReply(200, githubUser{ID: 123, Type: "User"}), nil
		case "/graphql":
			graphs++
			state := "OPEN"
			if graphs > 1 {
				state = "MERGED"
			}
			return jsonReply(200, json.RawMessage(`{"data":{"repository":{"id":"repo","nameWithOwner":"Fixture/Project","pullRequest":{
				"id":"pr","number":1,"headRefOid":"`+fixtureHead+`","baseRefOid":"`+fixtureSHA+`","baseRefName":"main",
				"state":"`+state+`","isDraft":false,"mergeable":"MERGEABLE","mergeStateStatus":"CLEAN","reviewDecision":null,
				"reviewThreads":{"totalCount":0,"nodes":[],"pageInfo":{"hasNextPage":false}}
			}}}}`)), nil
		case "/repos/" + repo + "/pulls/1/reviews":
			return jsonReply(200, []any{}), nil
		case "/repos/" + repo + "/commits/" + fixtureHead + "/check-runs":
			return jsonReply(200, json.RawMessage(`{"total_count":0,"check_runs":[]}`)), nil
		case "/repos/" + repo + "/commits/" + fixtureHead + "/status":
			return jsonReply(200, json.RawMessage(`{"total_count":0,"sha":"`+fixtureHead+`","statuses":[]}`)), nil
		}
		t.Fatalf("unexpected request: %s", r.URL.Path)
		return nil, nil
	})
	att := time.Now()
	dir := filepath.Join(t.TempDir(), "journal")
	j, err := approval.OpenJournal(dir, att, "")
	requireOK(t, err)
	defer j.Close()
	p.TrackMergeClosures(j)
	proposal, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: labelParams(repo, 1)}, approval.PeerLabel{}, att)
	requireOK(t, err)
	r, err := p.PRStatus()(t.Context(), prgates.Target{Repo: repo, Number: 1})
	requireOK(t, err)
	if r.Gates.MergeState.Reason != "not_open" || graphs != 2 {
		t.Fatalf("unexpected recheck: %+v, GraphQL calls: %d", r, graphs)
	}
	requireOK(t, j.Close())
	reopened, err := approval.OpenJournal(dir, time.Now(), "")
	requireOK(t, err)
	defer reopened.Close()
	v, _, err := reopened.Get(proposal.ID, time.Now())
	requireOK(t, err)
	if v.Status != approval.MergeMergedOtherwise || v.Frozen != nil || v.Version != proposal.Version+1 {
		t.Fatalf("retirement did not replay: %+v", v)
	}
}

func TestGitHubStatusUsesOnlyBoundReadCredential(t *testing.T) {
	s := Settings{GitHub: &GitHubSettings{Origin: githubHost, UserID: 12}}
	var paths []string
	userID := int64(12)
	redirect, oversized := false, false
	// Non-Signal fixture: GitHub status calls through the action client.
	p, err := New(s, t.TempDir(), nil, func(_ []string) http.RoundTripper {
		return tripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Scheme+"://"+r.URL.Host != githubHost || r.Header.Get("Authorization") != "Bearer fixture-read" {
				t.Error("request did not use the bound origin and read token")
			}
			route := r.Method + " " + r.URL.Path
			paths = append(paths, route)
			switch route {
			case "GET /user":
				return jsonReply(200, githubUser{ID: userID, Type: "User"}), nil
			case "POST /graphql":
				if redirect {
					ans := jsonReply(307, nil)
					ans.Header.Set("Location", githubHost+"/not-declared")
					return ans, nil
				}
				if oversized {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", maxResponse+1)))}, nil
				}
				var payload struct{ Query string }
				defer r.Body.Close()
				if json.NewDecoder(r.Body).Decode(&payload) != nil || !strings.HasPrefix(payload.Query, "query BeaconPR") || strings.Contains(payload.Query, "body") || strings.Contains(payload.Query, "title") {
					t.Error("unexpected GraphQL query")
				}
				return jsonReply(200, json.RawMessage(`{"data":{"repository":{"id":"repo","nameWithOwner":"acme/fixture","pullRequest":{
					"id":"pr","number":1,"headRefOid":"`+fixtureHead+`","baseRefOid":"`+fixtureSHA+`","baseRefName":"main",
					"state":"OPEN","isDraft":false,"mergeable":"MERGEABLE","mergeStateStatus":"CLEAN","reviewDecision":null,
					"reviewThreads":{"totalCount":0,"nodes":[],"pageInfo":{"hasNextPage":false,"endCursor":null}},"title":"HOSTILE PR TITLE"
				}}}}`)), nil
			case "GET /repos/acme/fixture/pulls/1/reviews":
				return jsonReply(200, json.RawMessage(`[{"id":1,"state":"COMMENTED","body":"HOSTILE REVIEW BODY"}]`)), nil
			case "GET /repos/acme/fixture/commits/" + fixtureHead + "/check-runs":
				return jsonReply(200, json.RawMessage(`{"total_count":2,"check_runs":[
					{"id":1,"name":"Cursor Bugbot","head_sha":"`+fixtureHead+`","status":"completed","conclusion":"success","app":{"id":11,"slug":"cursor"}},
					{"id":2,"name":"test","head_sha":"`+fixtureHead+`","status":"completed","conclusion":"success","app":{"id":22,"slug":"github-actions"}}]}`)), nil
			case "GET /repos/acme/fixture/commits/" + fixtureHead + "/status":
				return jsonReply(200, json.RawMessage(`{"total_count":0,"sha":"`+fixtureHead+`","statuses":[]}`)), nil
			default:
				t.Errorf("unexpected GitHub request: %s", route)
				return jsonReply(400, nil), nil
			}
		})
	})
	requireOK(t, err)
	var opens int
	p.github.read = func() (keychain.Secret, error) {
		opens++
		return secret("fixture-read"), nil
	}
	p.github.write = func([]byte) (keychain.Secret, error) {
		panic("read-only tool used write vault")
	}
	target := prgates.Target{Repo: "acme/fixture", Number: 1}
	r, err := p.PRStatus()(t.Context(), target)
	requireOK(t, err)
	if r.HeadSHA != fixtureHead || r.Verdict != "ready" || len(paths) != 6 || opens != 1 {
		t.Fatalf("%+v, paths %v, vault opens %d", r, paths, opens)
	}
	b, err := json.Marshal(r)
	requireOK(t, err)
	if strings.Contains(string(b), "HOSTILE") {
		t.Fatal("result exposed upstream text")
	}
	userID, paths = 13, nil
	if _, err := p.PRStatus()(t.Context(), target); err == nil || !slices.Equal(paths, []string{"GET /user"}) {
		t.Fatalf("unbound account reached PR reads: %v", paths)
	}
	userID, redirect, paths = 12, true, nil
	r, err = p.PRStatus()(t.Context(), target)
	requireOK(t, err)
	if r.Verdict != "blocked" || !slices.Equal(paths, []string{"GET /user", "POST /graphql"}) {
		t.Fatalf("%+v, paths %v", r, paths)
	}
	redirect, oversized, paths = false, true, nil
	r, err = p.PRStatus()(t.Context(), target)
	requireOK(t, err)
	if r.Verdict != "blocked" || r.Gates.Head.Reason != "pull_request_unavailable" || len(paths) != 2 {
		t.Fatalf("%+v, paths %v", r, paths)
	}
	p.prStatus.perHour = len(p.prStatus.reads)
	before := opens
	if _, err := p.PRStatus()(t.Context(), target); !quotaDenied(err) || opens != before || len(p.github.preflight.reads) != 0 {
		t.Fatal("quota failed to preclude a vault open or charged preflight")
	}
}

func TestGitHubActionEgressRoutes(t *testing.T) {
	s := Settings{GitHub: &GitHubSettings{Origin: githubHost, UserID: 12}}
	const repo = "/repos/{owner}/{repo}"
	const pull = repo + "/pulls/{number}"
	want := []string{
		"GET /user", "GET " + pull, "GET " + pull + "/reviews", "PUT " + pull + "/merge",
		"GET " + repo + "/rules/branches/{base}", "GET " + repo + "/branches/{ref}",
		"GET " + repo + "/commits/{sha}/check-runs", "GET " + repo + "/commits/{sha}/status",
		"GET " + repo + "/actions/runs", "POST /graphql",
	}
	for _, create := range []bool{false, true} {
		if create {
			s.GitHub.PRCreateRepositories = []string{"acme/fixture"}
			want = append(want, "GET "+repo, "GET "+repo+"/pulls", "GET "+repo+"/compare/{base_sha}...{head_sha}", "POST "+repo+"/pulls")
		}
		hosts := s.Hosts()
		if len(hosts) != 1 || hosts[0].Address != "gh.fixture.test:443" || !slices.Equal(hosts[0].Routes, want) {
			t.Fatalf("GitHub routes with PR creation enabled=%t: %+v", create, hosts)
		}
	}
}
