package actionexec

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/review"
)

func TestSlowVaultAndGitHubDoNotDelayMergeProposalAndTitleLandsLater(t *testing.T) {
	const title, repo = "Untrusted pull title", "CrossTerra/signal"
	// Short socket path for Darwin. Use clock steps and barriers instead of sleeps.
	dir, err := os.MkdirTemp("", "bl-")
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, os.RemoveAll(dir)) })
	var elapsed atomic.Int64
	now := func() time.Time { return time.Unix(1_800_000_000, elapsed.Load()) }
	j, err := approval.OpenJournal(dir, now(), "")
	requireOK(t, err)
	defer j.Close()
	origin, err := approval.ParseOrigin(approval.LocalOrigin, "")
	requireOK(t, err)
	vault, allowVault := make(chan struct{}, 1), make(chan struct{}, 1)
	github, allowGitHub := make(chan struct{}, 1), make(chan struct{}, 1)
	defer close(allowVault)
	defer close(allowGitHub)
	p, err := New(Settings{GitHub: &GitHubSettings{Origin: githubHost, UserID: 123}}, dir, now,
		func([]string) http.RoundTripper {
			return tripFunc(func(*http.Request) (*http.Response, error) {
				github <- struct{}{}
				<-allowGitHub
				return jsonReply(http.StatusOK, map[string]any{"number": 1, "title": title, "user": map[string]string{"login": "octo-cat"},
					"base": map[string]any{"ref": "main", "repo": map[string]string{"full_name": repo}},
					"head": map[string]string{"sha": fixtureHead}}), nil
			})
		})
	requireOK(t, err)
	p.github.read = func() (keychain.Secret, error) {
		vault <- struct{}{}
		<-allowVault
		return secret("fixture-read"), nil
	}
	opts := actsocket.Options{Origin: origin, Enabled: []approval.Action{approval.Merge}, Now: now}
	site := review.New(origin, j, now)
	site.SetState(dir)
	labels := j.OpenMergeLabels()
	site.SetMergeLabels(labels)
	worker := p.NewMergeLabeler(j, labels)
	opts.Proposed = func(kind approval.Action) {
		if kind == approval.Merge {
			worker.Wake()
		}
	}
	s, err := actsocket.Listen(dir, j, opts)
	requireOK(t, err)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	defer func() { requireOK(t, s.Close()); requireOK(t, <-done) }()
	code, ok := site.IssueOpen()
	if !ok {
		t.Fatal("could not issue fixture session")
	}
	page := func(path string, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host, req.RemoteAddr = origin.Host(), "127.0.0.1:40000"
		if cookie != nil {
			req.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		site.ServeHTTP(w, req)
		return w
	}
	cookies := page("/open?code="+code, nil).Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("missing fixture session")
	}
	start := time.Now()
	reply, err := actsocket.Call(ctx, dir, approval.Object{"op": "propose", "type": "github.merge", "reason": "fixture", "agent": approval.Object{"name": "fixture"},
		"params": approval.Object{"repo": repo, "number": int64(1), "base": "main", "head": fixtureHead, "method": "squash"}}, 0)
	requireOK(t, err)
	select {
	case <-vault:
		t.Fatal("proposal opened the vault before the label worker started")
	default:
	}
	if time.Since(start) >= 2*time.Second || !strings.Contains(string(reply), `"status":"pending"`) || strings.Contains(string(reply), title) {
		t.Fatalf("proposal did not return promptly and unlabelled: %s", reply)
	}
	before := page("/", cookies[0]).Body.String()
	if !strings.Contains(before, "not read yet") || strings.Contains(before, title) {
		t.Fatal("incorrect initial card")
	}
	var proposed struct{ ID string }
	requireOK(t, json.Unmarshal(reply, &proposed))
	challenge := func() []byte {
		v, _, err := j.Get(proposed.ID, now())
		requireOK(t, err)
		frozen, err := approval.Freeze(v.Proposal, approval.Binding{Origin: githubHost, Account: "github:user:123",
			Destination: approval.Object{"repository_id": int64(1234), "pr": int64(1), "base": "main"}}, "")
		requireOK(t, err)
		c, err := passkey.ApprovalChallenge(origin.URL(), j.ID(), []byte("fixture nonce"), []string{frozen.Hash})
		requireOK(t, err)
		return c
	}
	wantChallenge := challenge()
	workerCtx, cancelWorker := context.WithCancel(ctx)
	workerDone := make(chan struct{})
	go func() { defer close(workerDone); worker.Run(workerCtx) }()
	defer func() {
		cancelWorker()
		select {
		case allowVault <- struct{}{}:
		default:
		}
		select {
		case allowGitHub <- struct{}{}:
		default:
		}
		<-workerDone
	}()
	await := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatal("label work did not advance")
		}
	}
	await(vault)
	elapsed.Add(int64(2 * time.Second))
	allowVault <- struct{}{}
	await(github)
	elapsed.Add(int64(time.Second))
	allowGitHub <- struct{}{}
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	timeout := time.NewTimer(3 * time.Second)
	defer timeout.Stop()
	for labels.Snapshot().Entries[proposed.ID].Title == "" {
		select {
		case <-tick.C:
		case <-timeout.C:
			t.Fatal("worker did not publish the title")
		}
	}
	after := page("/", cookies[0]).Body.String()
	if !strings.Contains(after, "Title (author's text, not checked): <bdi>"+title+"</bdi>") || !strings.Contains(after, "octo-cat") {
		t.Fatal("late title did not land on the card")
	}
	if !bytes.Equal(challenge(), wantChallenge) {
		t.Fatal("a late title changed the approval challenge")
	}
}
