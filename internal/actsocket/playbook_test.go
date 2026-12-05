package actsocket

import (
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestPlaybookSocketReadSchemas(t *testing.T) {
	const origin = "https://signal.example.test"
	const person = "act_01m6a6ft00e40r2081040g2081"
	const other = "act_01m6a6ft00e40r2081040g2082"
	const elsewhere = "https://other.example.test"
	dir, _ := fixture(t, Options{
		PlaybookInbox:          func() (approval.PlaybookInbox, bool) { return approval.PlaybookInbox{}, true },
		PlaybookSessionMatches: func(o, p string) bool { return o == origin && p == person },
	}, socketLimits, false)
	for _, tt := range []struct {
		name string
		req  object
		err  string
		asks bool
	}{
		{"inbox", object{"op": "playbook-inbox"}, "", true},
		{"inbox rejects mismatched origin", object{"op": "playbook-inbox", "signal_origin": elsewhere, "person_id": person}, "invalid", false},
		{"inbox rejects mismatched person", object{"op": "playbook-inbox", "signal_origin": origin, "person_id": other}, "invalid", false},
		{"inbox rejects matching selectors too", object{"op": "playbook-inbox", "signal_origin": origin, "person_id": person}, "invalid", false},
		{"inbox rejects unknown field", object{"op": "playbook-inbox", "extra": true}, "invalid", false},
		{"session FYIs", object{"op": "playbook-session-fyis", "signal_origin": origin, "person_id": person}, "", false},
		{"session rejects mismatched origin", object{"op": "playbook-session-fyis", "signal_origin": elsewhere, "person_id": person}, "unavailable", false},
		{"session rejects mismatched person", object{"op": "playbook-session-fyis", "signal_origin": origin, "person_id": other}, "unavailable", false},
		{"session rejects missing origin", object{"op": "playbook-session-fyis", "person_id": person}, "invalid", false},
		{"session rejects missing person", object{"op": "playbook-session-fyis", "signal_origin": origin}, "invalid", false},
		{"session rejects wrong field type", object{"op": "playbook-session-fyis", "signal_origin": true, "person_id": person}, "invalid", false},
		{"session rejects unknown field", object{"op": "playbook-session-fyis", "signal_origin": origin, "person_id": person, "extra": true}, "invalid", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, err := Call(t.Context(), dir, tt.req, 0)
			check(t, err)
			reply, err := approval.ParseObject(b)
			check(t, err)
			code, _ := reply["error"].(string)
			_, hasFYIs := reply["fyis"]
			_, hasAsks := reply["asks"]
			if code != tt.err || hasFYIs != (code == "") || hasAsks != tt.asks {
				t.Fatalf("unexpected socket reply: %v", reply)
			}
		})
	}
}

func TestPlaybookSocketReadsRefuseSupervisedPeers(t *testing.T) {
	dir, _ := fixture(t, Options{
		Attribute: func(int) (string, error) { return "run_01m6a6ft00e81840g2081040g3", nil },
		PlaybookInbox: func() (approval.PlaybookInbox, bool) {
			t.Error("supervised peer reached the owner inbox")
			return approval.PlaybookInbox{}, true
		},
		PlaybookSessionMatches: func(string, string) bool { return true },
	}, socketLimits, false)
	for _, req := range []object{
		{"op": "playbook-inbox"},
		{"op": "playbook-session-fyis", "signal_origin": "https://signal.example.test", "person_id": "act_01m6a6ft00e40r2081040g2081"},
	} {
		b, err := Call(t.Context(), dir, req, 0)
		check(t, err)
		reply, err := approval.ParseObject(b)
		check(t, err)
		if reply["error"] != "unavailable" {
			t.Fatalf("supervised peer was not refused: %v", reply)
		}
	}
}
