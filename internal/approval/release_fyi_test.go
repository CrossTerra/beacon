package approval

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

func TestOwnerInboxReleaseFYIs(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2083"
	const id = "evt_01m6a6ft00e40r2081040g2083"
	for _, tc := range []struct {
		name, response string
		ok             bool
	}{
		{"owner", fmt.Sprintf(`{"person":{"id":%q},"playbook_asks":[],"playbook_fyis":[{"id":%q,"scope":"org","release":2,"released_at":"2026-12-01T01:00:00Z"}],"questions":[{"text":"not projected"}]}`, person, id), true},
		{"nonowner", fmt.Sprintf(`{"person":{"id":%q},"playbook_asks":[],"playbook_fyis":[]}`, person), true},
		{"wrong person", `{"person":{"id":"someone else"},"playbook_asks":[],"playbook_fyis":[]}`, false},
		{"not an approval app", fmt.Sprintf(`{"person":{"id":%q},"data":[]}`, person), false},
		{"invalid FYI", fmt.Sprintf(`{"person":{"id":%q},"playbook_asks":[],"playbook_fyis":[{"id":%q,"scope":"org","release":2}]}`, person, id), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", "local-fixture"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != playbookQueuePath+person || r.Header.Get("Authorization") != "Bearer local-fixture" {
					t.Error("unexpected FYI request")
				}
				fmt.Fprint(w, tc.response)
			}))
			defer s.Close()
			client, err := NewSignalPlaybook(s.URL, person, func(h http.Header) { h.Set("Authorization", "Bearer local-fixture") })
			must(t, err)
			defer client.Close()
			inbox, err := client.Inbox(t.Context())
			rows := inbox.FYIs
			if (err == nil) != tc.ok || tc.name == "owner" && (len(rows) != 1 || rows[0].ID != id) {
				t.Fatalf("wrong projection: %v, %v", rows, err)
			}
		})
	}
}
