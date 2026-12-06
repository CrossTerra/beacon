package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/source"
)

func TestResolutionFromCollectAndSweep(t *testing.T) {
	const reviewedAt = "2026-11-08T11:55:00Z"
	const requestAt = "2026-11-08T11:45:00Z"
	const timeline = `[
		{"id":1,"event":"review_requested","created_at":"` + requestAt + `","requested_reviewer":{"login":"winton"}},
		{"id":2,"event":"review_requested","created_at":"` + requestAt + `","requested_reviewer":{"login":"dana"}},
		{"id":3,"event":"review_requested","created_at":"` + requestAt + `","requested_team":{"slug":"dev","organization":{"login":"acme"}}},
		{"id":4,"event":"review_requested","created_at":"2026-11-08T11:57:00Z","requested_reviewer":{"login":"winton"}}
	]`
	const withdrawal = `,{"id":5,"event":"review_request_removed","created_at":"` + reviewedAt + `","requested_reviewer":{"login":"winton"}}]`
	for _, tc := range []struct {
		name, attrs, events, reviews string
		want                         int
		ask                          string
	}{
		{"merged", `"state":"closed","merged":true,"merged_at":"` + reviewedAt + `"`, timeline, `[]`, 1, ""},
		{"closed", `"state":"closed","closed_at":"` + reviewedAt + `"`, timeline, `[]`, 1, ""},
		{"reopened", `"state":"open","closed_at":"` + reviewedAt + `"`, timeline, `[]`, 0, ""},
		{"submitted", `"state":"open","requested_reviewers":[]`, timeline, `[{"id":9,"user":{"login":"winton"},"state":"APPROVED","submitted_at":"` + reviewedAt + `"}]`, 1, "github:acme/app#1:timeline:1"},
		{"withdrawn", `"state":"open","requested_reviewers":[{"login":"winton"}]`, timeline[:len(timeline)-1] + withdrawal, `[]`, 1, "github:acme/app#1:timeline:1"},
		{"team satisfied", `"state":"open","requested_teams":[]`, timeline, `[{"id":9,"user":{"login":"third"},"state":"COMMENTED","submitted_at":"` + reviewedAt + `"}]`, 1, "github:acme/app#1:timeline:3"},
		{"pending", `"state":"open","requested_reviewers":[]`, timeline, `[{"id":9,"user":{"login":"winton"},"state":"PENDING","submitted_at":"` + reviewedAt + `"}]`, 0, "github:acme/app#1:timeline:1"},
		{"reviewer still requested", `"state":"open","requested_reviewers":[{"login":"winton"}]`, timeline, `[{"id":9,"user":{"login":"winton"},"state":"APPROVED","submitted_at":"` + reviewedAt + `"}]`, 0, "github:acme/app#1:timeline:1"},
		{"team still requested", `"state":"open","requested_teams":[{"slug":"dev","organization":{"login":"acme"}}]`, timeline, `[{"id":9,"user":{"login":"third"},"state":"APPROVED","submitted_at":"` + reviewedAt + `"}]`, 0, "github:acme/app#1:timeline:3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Non-Signal fixture: serves GitHub pull request, timeline, and review reads.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Date", "Sun, 08 Nov 2026 12:00:00 GMT")
				switch r.URL.Path {
				case "/user":
					io.WriteString(w, `{"login":"winton"}`)
				case "/user/teams", "/repos/acme/app/pulls/1/comments":
					io.WriteString(w, `[]`)
				case "/search/issues":
					io.WriteString(w, `{"total_count":1,"items":[{"number":1,"updated_at":"2026-11-08T11:58:00Z","user":{"login":"dana"},"repository_url":"https://api.github.com/repos/acme/app","pull_request":{"url":"x"}}]}`)
				case "/repos/acme/app/pulls/1":
					fmt.Fprintf(w, `{"number":1,"title":"private","body":"private","user":{"login":"dana"},"assignees":[{"login":"winton"}],"mergeable":true,"base":{"repo":{"id":42,"full_name":"acme/app"}},%s}`, tc.attrs)
				case "/repos/acme/app/issues/1/timeline":
					if !json.Valid([]byte(tc.events)) {
						t.Error("invalid test timeline")
					}
					io.WriteString(w, tc.events)
				case "/repos/acme/app/pulls/1/reviews":
					io.WriteString(w, tc.reviews)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			s := newTest(t, srv, []string{"acme/app"}, nil)
			ctx := context.Background()
			col, err := s.Collect(ctx, []byte("2026-11-08T12:00:00Z"))
			if err != nil {
				t.Fatal(err)
			}
			var normal []source.Item
			for _, it := range col.Items {
				if it.Type == source.Resolved {
					normal = append(normal, it)
				}
			}
			if len(normal) != tc.want {
				t.Fatalf("normal resolution: %+v", normal)
			}
			got, err := s.Resolve(ctx, "github:pr:acme/app#1", tc.ask, TypeReviewRequested)
			if err != nil || !reflect.DeepEqual(normal, got) {
				t.Fatalf("sweep = %+v, normal = %+v, err = %v", got, normal, err)
			}
			if len(got) != 0 {
				it := got[0]
				if err := source.Validate(it, s.Fields(), s.StateFields()); err != nil || it.OccurredAt.Format(time.RFC3339) != reviewedAt ||
					len(it.Fields) != 0 || len(it.State) != 0 || it.Own || it.Native != "" ||
					(tc.ask != "" && (len(it.CloseOnly) != 1 || it.CloseOnly[0] != tc.ask)) || (tc.ask == "" && len(it.CloseOnly) != 0) {
					t.Fatalf("evidence = %+v, err = %v", it, err)
				}
			}
			if got, err := s.Resolve(ctx, "github:pr:outside/repo#1", tc.ask, TypeReviewRequested); len(got) != 0 || err != nil {
				t.Fatalf("outside scope: %v %v", got, err)
			}
		})
	}
}
