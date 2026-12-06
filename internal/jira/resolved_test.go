package jira

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/CrossTerra/beacon/internal/source"
)

func TestResolutionFromCollectAndSweep(t *testing.T) {
	for _, tc := range []struct {
		name, fields string
		terminal     bool
	}{
		{"done category", `"status":{"name":"Released","statusCategory":{"key":"done"}}`, true},
		{"resolution", `"status":{"name":"Verified"},"resolution":{"name":"Fixed"}`, true},
		{"done", `"status":{"name":"Done"}`, true},
		{"closed", `"status":{"name":"Closed"}`, true},
		{"resolved", `"status":{"name":"Resolved"}`, true},
		{"open", `"status":{"name":"Open","statusCategory":{"key":"new"}},"resolution":null`, false},
		{"unresolved", `"status":{"name":"Reopened"},"resolution":{"name":"Unresolved"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Date", "Sun, 08 Nov 2026 12:00:00 GMT")
				switch r.URL.Path {
				case "/rest/api/3/myself":
					io.WriteString(w, `{"accountId":"acc-winton","timeZone":"UTC"}`)
				case "/rest/api/3/search/jql":
					io.WriteString(w, `{"issues":[{"key":"ENG-1"}],"isLast":true}`)
				case "/rest/api/3/issue/ENG-1":
					fields := r.URL.Query().Get("fields")
					if fields != "status,resolution,updated" && fields != "summary,status,assignee,priority,issuetype,duedate,resolution,project,updated" {
						t.Errorf("unexpected field list %q", fields)
					}
					fmt.Fprintf(w, `{"key":"ENG-1","fields":{"summary":"private","updated":"2026-11-08T11:50:00.000+0000",%s}}`, tc.fields)
				case "/rest/api/3/issue/ENG-1/changelog":
					io.WriteString(w, `{"values":[],"isLast":true}`)
				case "/rest/api/3/issue/ENG-1/comment":
					io.WriteString(w, `{"comments":[],"total":0}`)
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			s := newTest(t, srv)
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
			if (len(normal) == 1) != tc.terminal {
				t.Fatalf("normal resolution: %+v", normal)
			}
			got, err := s.Resolve(ctx, "jira:ENG-1", "ask", TypeCommented)
			if err != nil || !reflect.DeepEqual(normal, got) {
				t.Fatalf("sweep = %+v, normal = %+v, err = %v", got, normal, err)
			}
			if len(got) != 0 {
				it := got[0]
				if err := source.Validate(it, s.Fields(), s.StateFields()); err != nil || len(it.Fields) != 0 || len(it.State) != 0 || it.Own || it.Native != "" {
					t.Fatalf("evidence = %+v, err = %v", it, err)
				}
			}
			if got, err := s.Resolve(ctx, "jira:OTHER-1", "ask", TypeCommented); len(got) != 0 || err != nil {
				t.Fatalf("outside scope: %v %v", got, err)
			}
		})
	}
}
