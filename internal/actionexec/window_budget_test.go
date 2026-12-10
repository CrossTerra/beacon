package actionexec

import (
	"errors"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestReadSlotContentionIsNotQuotaExhaustion(t *testing.T) {
	b := newBudget(1, 1)
	release, err := b.enter()
	requireOK(t, err)
	defer release()
	_, err = b.enter()
	var r approval.Refusal
	if !errors.Is(err, approval.ErrReadSlotBusy) || !errors.As(err, &r) || r.Code != "busy" {
		t.Fatalf("unexpected slot refusal: %v", err)
	}
	if code, transient := approval.WindowPreflightRefusal(err); code != "busy" || !transient {
		t.Fatalf("slot contention: code=%q transient=%t", code, transient)
	}
	at := time.Now()
	requireOK(t, b.take(at))
	err = b.take(at)
	if errors.Is(err, approval.ErrReadSlotBusy) || !errors.As(err, &r) || r.Code != "busy" {
		t.Fatalf("unexpected quota refusal: %v", err)
	}
	if code, transient := approval.WindowPreflightRefusal(err); code != "busy" || transient {
		t.Fatalf("quota exhaustion: code=%q transient=%t", code, transient)
	}
}

// Exercise the ordinary dispatch paths, with a fresh quota and a one-page GitHub response
// and a Slack thread whose membership is already in conversations.info. Pagination and
// earlier actions may still exhaust quota; the handler must fail before any write then.
func TestApproveAllFinalReadBudget(t *testing.T) {
	t.Run("GitHub", func(t *testing.T) {
		m := mergeTest(t)
		for i := 1; i <= 40; i++ {
			m.f.state, m.f.merged = "open", false
			p, err := m.j.Add(m.p.Request, approval.PeerLabel{}, m.at)
			requireOK(t, err)
			f, err := approval.Freeze(p, approval.Binding{Origin: m.f.origin, Account: "github:user:123", Destination: approval.Object{"repository_id": int64(456), "pr": int64(140), "base": "main"}}, "")
			requireOK(t, err)
			requireOK(t, m.j.ApproveAll([]approval.Frozen{f}, []byte("cred"), nil, m.at))
			v, err := m.j.StartAsserted(p.ID, m.at)
			requireOK(t, err)
			m.run(v)
		}
		if m.f.puts < approval.ApproveAllLimit || m.f.puts >= 40 {
			t.Fatalf("got %d writes under final quota", m.f.puts)
		}
		t.Logf("GitHub final reads reached %d of 40 writes", m.f.puts)
	})
	t.Run("Slack", func(t *testing.T) {
		s := slackTest(t)
		placed := s.propose(requestPost(fixtureChannel, fixtureRoot), "")
		writes := 0
		for i := 1; i <= 40; i++ {
			p, err := s.j.AddSlack(placed.Request, approval.PeerLabel{}, s.at, *placed.Slack)
			requireOK(t, err)
			f, err := approval.Freeze(p, approval.Binding{Origin: "https://slack.com", Account: placed.Slack.Account, Destination: approval.Object{"workspace": fixtureTeam, "channel": fixtureChannel, "thread_ts": fixtureRoot}}, "")
			requireOK(t, err)
			requireOK(t, s.j.ApproveAll([]approval.Frozen{f}, []byte("cred"), nil, s.at))
			v, err := s.j.StartAsserted(p.ID, s.at)
			requireOK(t, err)
			s.run(v)
			if s.view(p.ID).Status == "executed" {
				writes++
			}
		}
		if writes != 40 {
			t.Fatalf("got %d writes under final quota", writes)
		}
		t.Logf("Slack final reads reached %d of 40 writes", writes)
	})
}
