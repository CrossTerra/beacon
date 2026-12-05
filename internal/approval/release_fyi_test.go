package approval

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestReadReleaseFYIs(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2083"
	const id = "evt_01m6a6ft00e40r2081040g2083"
	for _, tc := range []struct {
		name, response string
		ok             bool
	}{
		{"owner", fmt.Sprintf(`{"person":{"id":%q},"playbook_fyis":[{"id":%q,"scope":"org","release":2,"released_at":"2026-12-01T01:00:00Z"}],"questions":[{"text":"not projected"}]}`, person, id), true},
		{"nonowner", fmt.Sprintf(`{"person":{"id":%q},"playbook_fyis":[]}`, person), true},
		{"wrong person", `{"person":{"id":"someone else"},"playbook_fyis":[]}`, false},
		{"not an approval app", fmt.Sprintf(`{"person":{"id":%q},"data":[]}`, person), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != ReleaseFYIQueuePath || r.Header.Get("Authorization") != "Bearer local-fixture" {
					t.Error("unexpected FYI request")
				}
				fmt.Fprint(w, tc.response)
			}))
			defer s.Close()
			rows, err := ReadReleaseFYIs(t.Context(), s.URL, person, func(h http.Header) { h.Set("Authorization", "Bearer local-fixture") })
			if (err == nil) != tc.ok || tc.name == "owner" && (len(rows) != 1 || rows[0].ID != id) {
				t.Fatalf("wrong projection: %v, %v", rows, err)
			}
		})
	}
}
