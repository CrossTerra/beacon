package approval

import (
	"crypto/sha256"
	"net/http"
	"testing"
)

func TestSignalWorktreeRunRecordCalls(t *testing.T) {
	j := open(t, scratch(t), t0)
	r := runRequest()
	r.Params["worktree"] = "feature"
	r.Params["continue"] = "run_01m7x1v080ec1r60r30c1g60r4"
	p := put(t, j, r)
	must(t, j.Approve(freeze(t, p, ""), t0))
	s := signalFake(t, "runner_worktree_records")
	drain(t, j, s, who, DrainResult{Sent: 2})
	wire, err := ParseObject(s.stored[1])
	must(t, err)
	params := obj(obj(obj(wire["sealed"])["metadata"])["params"])
	if params["worktree"] != r.Params["worktree"] || params["continue"] != r.Params["continue"] {
		t.Fatal("missing approved worktree or continuation in the wire record")
	}
}

func TestSignalRecordActionOptIn(t *testing.T) {
	for _, tc := range []struct {
		name    string
		actions []Action
		counts  map[Action]int
	}{
		{"omit both", nil, map[Action]int{Merge: 1}},
		{"PR only", []Action{PRCreate}, map[Action]int{PRCreate: 1, Merge: 1}},
		{"Gmail only", []Action{GmailSend}, map[Action]int{GmailSend: 4, Merge: 1}},
		{"both", []Action{GmailSend, PRCreate}, map[Action]int{GmailSend: 4, PRCreate: 1, Merge: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := scratch(t)
			j := open(t, dir, t0)
			j.SetSignalRecordActions(tc.actions)
			p, f := addFixturePR(t, j, t0)
			g, err := j.AddGmail(Request{Type: GmailSend, Agent: "fixture", Reason: "fixture", Params: newGmailParams()},
				PeerLabel{}, t0, GmailPlacement{Account: "owner@example.test"})
			must(t, err)
			gf, err := Freeze(g, Binding{Origin: GmailOrigin, Account: "owner@example.test", Destination: Object{}}, "")
			must(t, err)
			must(t, j.ReserveGmailSend(gf, t0, 10))
			must(t, j.ApproveAll([]Frozen{gf}, []byte{1}, nil, t0))
			must(t, j.ApproveAll([]Frozen{f}, []byte{1}, nil, t0))
			_, err = j.StartAsserted(g.ID, t0)
			must(t, err)
			must(t, j.ClaimGmailDispatch(g.ID, "101", "<beacon.0123456789abcdef0123456789abcdef@beacon.invalid>", t0))
			must(t, j.SetResult(g.ID, Result{ConfirmedBy: "reply", Native: "gmail:message:abc", Text: "Sent through Gmail."}, t0))
			_, err = j.StartAsserted(p.ID, t0)
			must(t, err)
			if !j.ClaimDispatch(p.ID) {
				t.Fatal("local PR dispatch refused")
			}
			must(t, j.SetResult(p.ID, Result{ConfirmedBy: "reply", Native: "github:pr:fixture/repo#42", Text: PRCreated}, t0))
			if got, want := j.DeliveryStatus().Waiting, int64(tc.counts[PRCreate]+tc.counts[GmailSend]); got != want {
				t.Fatalf("queued %d newer records, want %d", got, want)
			}
			_, err = j.Add(mergeRequest(), PeerLabel{}, t0)
			must(t, err)
			must(t, j.Close())
			j = open(t, dir, t0)
			defer j.Close()
			// The routing decision survives settings changes and replay in both directions.
			j.SetSignalRecordActions([]Action{PRCreate, GmailSend})
			status(t, j, p.ID, t0, "executed")
			status(t, j, g.ID, t0, "executed")
			features := []string{"app_records"}
			for _, action := range tc.actions {
				switch action {
				case GmailSend:
					features = append(features, "gmail_send_records")
				case PRCreate:
					features = append(features, "pr_create_records")
				}
			}
			s := signalFake(t, features...)
			drain(t, j, s, who, DrainResult{Sent: tc.counts[PRCreate] + tc.counts[GmailSend] + 1})
			counts := map[Action]int{}
			for _, b := range s.stored {
				o, err := ParseObject(b)
				must(t, err)
				counts[Action(text(obj(o["metadata"]), "action"))]++
			}
			for _, action := range []Action{PRCreate, GmailSend, Merge} {
				if counts[action] != tc.counts[action] {
					t.Fatalf("wrong action counts: %v", counts)
				}
			}
		})
	}
}

func TestOptedInPRRecordRefusalStopsOrderedDelivery(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	j.SetSignalRecordActions([]Action{PRCreate})
	p, f := addFixturePR(t, j, t0)
	must(t, j.ApproveAll([]Frozen{f}, []byte{1}, nil, t0))
	_, err := j.StartAsserted(p.ID, t0)
	must(t, err)
	if !j.ClaimDispatch(p.ID) {
		t.Fatal("missing claim")
	}
	must(t, j.SetResult(p.ID, Result{ConfirmedBy: "reply", Native: "github:pr:fixture/repo#42", Text: PRCreated}, t0))
	_, err = j.Add(mergeRequest(), PeerLabel{}, t0)
	must(t, err)
	s := signalFake(t, "pr_create_records")
	s.script[key(j, 4)] = []refusal{{status: http.StatusBadRequest, code: "invalid", field: "/metadata/action"}}
	drain(t, j, s, who, DrainResult{Stopped: "refused:400"})
	must(t, j.Close())
	j = open(t, dir, t0)
	defer j.Close()
	if got := j.DeliveryStatus(); got != (DeliveryStatus{Waiting: 2, Stopped: "refused:400"}) {
		t.Fatalf("stop not visible after replay: %+v", got)
	}
	drain(t, j, s, who, DrainResult{Stopped: "refused:400"})
	if len(s.posted) != 1 {
		t.Fatal("a stopped outbox retried or sent a later record")
	}
}

func TestSignalWindowOmitsStandalonePRActions(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		j := open(t, scratch(t), t0)
		if enabled {
			j.SetSignalRecordActions([]Action{PRCreate})
		}
		must(t, EnrollPasskey(j.dir, 0, t0, []byte("fixture vault"), func([]byte) error { return nil }, func() error { return nil }))
		pr, pf := addFixturePR(t, j, t0)
		merge, err := j.Add(mergeRequest(), PeerLabel{}, t0)
		must(t, err)
		mf, err := Freeze(merge, Binding{Origin: "https://api.github.com", Account: "github:user:42",
			Destination: Object{"pr": merge.Params["number"], "base": merge.Params["base"], "repository_id": int64(1)}}, "")
		must(t, err)
		must(t, j.ApproveWindow([]Frozen{pf, mf}, []byte{1}, make([]byte, 32), t0, NewWindowGrant(t0), func() {},
			WindowGuard{VaultHash: sha256.Sum256([]byte("fixture vault")), Changed: func() WindowEnd { return "" }}))
		status(t, j, pr.ID, t0, "approved")
		s := signalFake(t, "window_records")
		// The fake checks that all listed proposals exist and that the wire statement hash matches.
		drain(t, j, s, who, DrainResult{Sent: 3})
		wire, err := ParseObject(s.stored[1])
		must(t, err)
		approved := obj(wire["metadata"])["approved"].([]any)
		if len(approved) != 1 || obj(approved[0])["proposal"] != merge.ID {
			t.Fatalf("wrong wire approvals with PR opt-in %v: %v", enabled, approved)
		}
		must(t, j.Close())
	}
}
