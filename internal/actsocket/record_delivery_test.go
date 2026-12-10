package actsocket

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

type refuseRecords struct{ reason string }

func (r refuseRecords) PostRecord(context.Context, []byte) approval.RecordAnswer {
	return approval.RecordAnswer{Stopped: r.reason}
}

func TestApprovalAttentionReportsBlockedDeliveryWithoutRefusalText(t *testing.T) {
	dir, s := fixture(t, Options{}, socketLimits, false)
	at := s.opts.Now()
	_, err := s.journal.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "private reason", Params: object{
		"checkout": "repo", "model": "fixture/model", "prompt": "private prompt",
	}}, approval.PeerLabel{}, at)
	check(t, err)
	c := connect(t, dir)
	attention := func() object {
		t.Helper()
		reply := c.call(object{"op": "approval-attention"})
		delivery, _ := reply["record_delivery"].(object)
		return delivery
	}
	want(t, attention(), object{"blocked": false})

	stoppedAt := time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC)
	s.journal.SetWindowClock(func() time.Time { return stoppedAt })
	who := approval.SignalIdentity{Person: "act_01m6a6ft00e40r2081040g2081", Handle: "fixture"}
	out, err := s.journal.Drain(t.Context(), who, refuseRecords{"refused:400:/metadata/private-server-text"})
	check(t, err)
	if out.Stopped == "" {
		t.Fatal("fixture refusal did not stop delivery")
	}
	got := attention()
	want(t, got, object{"blocked": true, "type": "app.action.proposed", "action": "agent.run", "stopped_by": "server",
		"status_class": "4xx", "since": "2026-12-09T10:30:00Z"})
	for _, value := range got {
		if text, _ := value.(string); strings.Contains(text, "private") || strings.Contains(text, "refused") {
			t.Fatalf("delivery state carried content or refusal text: %v", got)
		}
	}
	check(t, s.journal.ResumeDelivery())
	want(t, attention(), object{"blocked": false})

	// A local stop never reached the network; it reports no status class.
	_, err = s.journal.Drain(t.Context(), approval.SignalIdentity{Person: "@fixture"}, refuseRecords{"unused"})
	check(t, err)
	want(t, attention(), object{"blocked": true, "type": "app.action.proposed", "action": "agent.run", "stopped_by": "local",
		"since": "2026-12-09T10:30:00Z"})
}
