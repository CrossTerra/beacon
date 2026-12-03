package approval

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPRCreateIncomingHTTPFailureLabels(t *testing.T) {
	for status := 400; status <= 499; status++ {
		want := fmt.Sprintf("GitHub rejected the request (HTTP %d).", status)
		if status == 408 || status == 422 {
			want = "" // The handler does not record these as github_NNN.
		}
		if got := prCreateFailureLabel(fmt.Sprintf("github_%d", status)); got != want {
			t.Errorf("HTTP %d: got %q, want %q", status, got, want)
		}
	}
	for _, code := range []string{"github_40", "github_4_3", "github_0403", "github_403_detail", "github_500", "reply_unclear", "provider_error_text"} {
		if got := prCreateFailureLabel(code); got != "" {
			t.Errorf("unexpected label for %q: %q", code, got)
		}
	}
}

func TestPRCreateRecords(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	j := open(t, scratch(t), at)
	j.SetSignalRecordActions([]Action{PRCreate})
	p, f := addFixturePR(t, j, at)
	must(t, j.ApproveAll([]Frozen{f}, []byte("fixture-credential"), nil, at))
	_, err := j.StartAsserted(p.ID, at)
	must(t, err)
	if len(j.queue) != 0 {
		t.Fatal("a pre-creation record was queued without a PR subject")
	}
	if !j.ClaimDispatch(p.ID) {
		t.Fatal("missing claim")
	}
	r := Result{Native: "github:pr:other/repo#4", ConfirmedBy: "reply", Text: PRCreated}
	if j.SetResult(p.ID, r, at) == nil {
		t.Fatal("accepted native result for a different repository")
	}
	r.Native = "github:pr:fixture/repo#42"
	must(t, j.SetResult(p.ID, r, at))
	if len(j.queue) != 1 {
		t.Fatal("expected exactly one terminal record")
	}
	b, err := j.beginDelivery(who)
	must(t, err)
	o, err := ParseObject(b)
	must(t, err)
	m := o["metadata"].(Object)
	if o["subject"] != r.Native || o["type"] != "app.action.executed" || m["native"] != r.Native || m["action"] != string(PRCreate) || o["sealed"] != nil || strings.Contains(string(b), "private") {
		t.Fatalf("unexpected projection: %s", b)
	}
}

func addFixturePR(t *testing.T, j *Journal, at time.Time) (Proposal, Frozen) {
	t.Helper()
	p, err := j.Add(Request{Type: PRCreate, Agent: "fixture", Reason: "private reason", Params: Object{
		"repo": "Fixture/Repo", "head": "private-branch", "head_sha": strings.Repeat("a", 40), "base": "main",
		"title": "private title", "body": "private body", "draft": true,
	}}, PeerLabel{}, at)
	must(t, err)
	f, err := Freeze(p, Binding{Origin: "https://api.github.com", Account: "github:user:42",
		Destination: Object{"head": "private-branch", "base": "main", "repository_id": int64(1)}}, "")
	must(t, err)
	return p, f
}

func TestGitHubPRURL(t *testing.T) {
	const native = "github:pr:fixture/repo#42"
	const public = "https://github.com/fixture/repo/pull/42"
	for _, tc := range []struct{ origin, want string }{
		{"https://api.github.com", public},
		{"https://api.github.com:443", public},
		{"https://api.github.com:8443", ""},
		{"https://enterprise.example.test/api/v3", ""},
		{"https://api.enterprise.example.test", ""},
		{"https://api.github.com.lookalike.test", ""},
	} {
		if got := GitHubPRURL(native, tc.origin); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.origin, got, tc.want)
		}
	}
}
