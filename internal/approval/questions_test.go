package approval

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

func TestQuestionReadsRefuseRedirectsAndWrongPerson(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	var forwarded atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { forwarded.Add(1) }))
	defer other.Close()
	for _, tc := range []struct {
		name  string
		serve http.HandlerFunc
	}{
		{"redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) }},
		{"wrong fallback person", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == openQuestionsPath {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			fmt.Fprintln(w, `{"person":{"id":"act_01m6a6ft00e40r2081040g2082"},"questions":[]}`)
		}},
		{"opaque failure", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "fixture private question", http.StatusServiceUnavailable)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", "sig_fixture_app"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path := r.URL.RequestURI()
				if r.Method != http.MethodGet || path != "/api/questions" &&
					!(tc.name == "wrong fallback person" && path == "/api/queue?limit=1&text=false") {
					t.Error("question list did not use the inbox or its envelope-only fallback after 404")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				tc.serve(w, r)
			}))
			defer fake.Close()
			got, err := ReadOpenQuestions(t.Context(), fake.URL, person, func(h http.Header) {
				h.Set("Authorization", "Bearer sig_fixture_app")
			})
			if got != nil || err != errOpenQuestions || forwarded.Load() != 0 {
				t.Fatal("question read forwarded a request or released an invalid result")
			}
		})
	}
}
