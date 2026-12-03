package approval

import (
	"strings"
	"testing"
	"time"
)

func TestPRCreateRecords(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	j, err := OpenJournal(t.TempDir(), at, "")
	must(t, err)
	defer j.Close()
	p, err := j.Add(Request{Type: PRCreate, Agent: "fixture", Reason: "private reason", Params: Object{
		"repo": "Fixture/Repo", "head": "private-branch", "head_sha": strings.Repeat("a", 40), "base": "main",
		"title": "private title", "body": "private body", "draft": true,
	}}, PeerLabel{}, at)
	must(t, err)
	f, err := Freeze(p, Binding{Origin: "https://api.github.com", Account: "github:user:42",
		Destination: Object{"head": "private-branch", "base": "main", "repository_id": int64(1)}}, "")
	must(t, err)
	must(t, j.ApproveAll([]Frozen{f}, []byte("fixture-credential"), nil, at))
	_, err = j.StartAsserted(p.ID, at)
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
