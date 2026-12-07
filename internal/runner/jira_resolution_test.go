package runner

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/cursor"
	"github.com/CrossTerra/beacon/internal/jira"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/outbox"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/source"
)

func TestJiraStatusFailurePreservesCursorAndRetriesResolution(t *testing.T) {
	for _, code := range []int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusInternalServerError} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			const subject, askKey = "jira:ENG-1", "jira:ENG-1:123:comment"
			const before, after = "2026-11-08T12:00:00Z", "2026-11-08T12:30:00Z"
			f := newFixture(t)
			f.clock.t, _ = time.Parse(time.RFC3339, after)
			var recoverStatus atomic.Bool
			var reads atomic.Int32
			// Non-Signal fixture: serves Jira reads, including the retryable status failure.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Date", "Sun, 08 Nov 2026 12:30:00 GMT")
				switch r.URL.Path {
				case "/rest/api/3/myself":
					io.WriteString(w, `{"accountId":"person","timeZone":"UTC"}`)
				case "/rest/api/3/search/jql":
					io.WriteString(w, `{"issues":[{"key":"ENG-1"}],"isLast":true}`)
				case "/rest/api/3/issue/ENG-1":
					io.WriteString(w, `{"key":"ENG-1","fields":{"status":{"id":"103","name":"Released","statusCategory":{"key":"done"}}}}`)
				case "/rest/api/3/issue/ENG-1/changelog":
					io.WriteString(w, `{"values":[{"id":"12","created":"2026-11-08T11:50:00.000+0000","items":[{"field":"status","from":"101","fromString":"In Review","to":"103","toString":"Released"}]}],"isLast":true}`)
				case "/rest/api/3/issue/ENG-1/comment":
					io.WriteString(w, `{"comments":[],"total":0}`)
				case "/rest/api/3/status/101":
					reads.Add(1)
					if !recoverStatus.Load() {
						if code == http.StatusTooManyRequests {
							w.Header().Set("Retry-After", "121")
						}
						w.WriteHeader(code)
						return
					}
					io.WriteString(w, `{"id":"101","statusCategory":{"key":"indeterminate"}}`)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			src, err := jira.New(jira.Options{Site: "fixture", Projects: []string{"ENG"}, Base: srv.URL, HTTP: srv.Client(), Now: f.clock.now,
				Creds: func() (keychain.Secret, error) { return keychain.Pair("person@example.test", "fixture") }})
			if err != nil {
				t.Fatal(err)
			}
			r, done := resolutionRunner(f, true, src)
			defer done()
			r.Rules, err = rules.Parse([]byte("rules:\n  - {name: comments, match: {source: jira, type: commented}, tier: send, ask: me, close_when_resolved: true}\n"))
			if err != nil {
				t.Fatal(err)
			}
			cur, err := cursor.Open(f.dir)
			if err != nil {
				t.Fatal(err)
			}
			r.Cursors = cur
			if err := cur.Commit(src.Name(), []byte(before)); err != nil {
				t.Fatal(err)
			}
			askAt, _ := time.Parse(time.RFC3339, "2026-11-08T11:49:00Z")
			addResolutionAskAt(t, r, src.Name(), subject, askKey, jira.TypeCommented, outbox.Pending, nil, askAt)

			rep, err := r.Run(t.Context())
			if got, _ := cur.Get(src.Name()); err != nil || len(rep.Failed) != 1 || string(got) != before || reads.Load() != 1 || len(closeBodies(t, f)) != 0 {
				t.Fatalf("failed status read: cursor %q, reads %d, report %+v, err %v", got, reads.Load(), rep, err)
			}

			// Let the throttle expire so the sweep sees the provider failure at the status endpoint too.
			f.clock.t = f.clock.t.Add(3 * time.Minute)
			if evidence, err := src.Resolve(t.Context(), subject, askKey, jira.TypeCommented); err == nil || len(evidence) != 0 || reads.Load() != 2 ||
				(code == http.StatusTooManyRequests && !errors.Is(err, source.ErrRateLimited)) {
				t.Fatalf("sweep status read: evidence %+v, reads %d, err %v", evidence, reads.Load(), err)
			}

			recoverStatus.Store(true)
			f.clock.t = f.clock.t.Add(3 * time.Minute)
			rep, err = r.Run(t.Context())
			if got, _ := cur.Get(src.Name()); err != nil || len(rep.Failed) != 0 || string(got) != after || reads.Load() != 3 {
				t.Fatalf("retry: cursor %q, reads %d, report %+v, err %v", got, reads.Load(), rep, err)
			}
			if got := closeBodies(t, f); len(got) != 1 || got[0].Closes[0].Key != askKey {
				t.Fatalf("retry did not close the ask from the retained window: %+v", got)
			}
		})
	}
}
