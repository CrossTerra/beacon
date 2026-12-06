package jira

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/source"
)

func TestResolutionFromCollectAndSweep(t *testing.T) {
	const first = "2026-11-08T11:49:00.000+0000"
	const second = "2026-11-08T11:54:00.000+0000"
	const old = "2026-11-01T11:49:00.000+0000"
	const floor = "2026-11-08T11:45:00.000+0000"
	const dated = `,"resolution":{"name":"Fixed"},"resolutiondate":"`
	ids := map[string]string{"In Review": "101", "Done": "102", "Released": "103", "Closed": "104", "Resolved": "105", "QA Passed": "106", "Unknown": "107", "Wrong ID": "108", "Invalid ID": "../myself", "No Category": "109", "Missing Category": "110"}
	move := func(at, from, to string) string {
		return fmt.Sprintf(`{"id":"12","created":%q,"items":[{"field":"status","from":%q,"fromString":%q,"to":%q,"toString":%q}]}`, at, ids[from], from, ids[to], to)
	}
	const custom = `"status":{"id":"103","name":"Released","statusCategory":{"key":"done"}}`
	const release = `{"id":"34","created":"` + second + `","items":[{"fieldId":"status","from":"101","fromString":"In Review","to":"103","toString":"Former Name"}]}`
	for _, tc := range []struct {
		name, fields, history, datedAt string
		inWindow                       bool
	}{
		{"done category and renamed status", custom, release, second, true},
		{"custom terminal to terminal", custom, move(first, "In Review", "QA Passed") + "," + move(second, "QA Passed", "Released"), first, true},
		{"custom terminal to terminal with dated resolution", custom + dated + first + `"`, move(second, "QA Passed", "Released"), first, true},
		{"resolution date", `"status":{"name":"Verified"}` + dated + first + `"`, "", first, true},
		{"done", `"status":{"name":"Done"}`, move(first, "In Review", "Done"), first, true},
		{"terminal to terminal", `"status":{"name":"Closed"}`, move(first, "In Review", "Done") + "," + move(second, "Done", "Closed"), first, true},
		{"resolved", `"status":{"name":"Resolved"}`, move(first, "In Review", "Resolved"), first, true},
		{"outside window", custom, move(old, "In Review", "Released"), old, false},
		{"at window boundary", custom, move(floor, "In Review", "Released"), floor, true},
		{"reopened and cleared", `"status":{"name":"Open","statusCategory":{"key":"new"}},"resolution":null`, move(first, "Done", "Open"), "", false},
		{"reopened but still fixed", `"status":{"name":"Reopened"}` + dated + old + `"`, move(first, "Done", "Reopened"), old, false},
		{"closed again with old resolution date", custom + dated + old + `"`, move(old, "Done", "In Review") + "," + release, second, true},
		{"unresolved", `"status":{"name":"Reopened"},"resolution":{"name":"Unresolved"},"resolutiondate":"` + first + `"`, "", "", false},
		{"no dated resolution", `"status":{"name":"Done"}`, "", "", false},
		{"invalid date", `"status":{"name":"Verified"}` + dated + `invalid"`, "", "", false},
		{"history disagrees with current status", custom, move(first, "In Review", "Done"), "", false},
		{"category unavailable", custom, move(second, "Unknown", "Released"), "", false},
		{"category unavailable with dated resolution", custom + dated + first + `"`, move(second, "Unknown", "Released"), first, true},
		{"undefined category", custom, move(second, "No Category", "Released"), "", false},
		{"missing category", custom, move(second, "Missing Category", "Released"), "", false},
		{"wrong status response", custom, move(second, "Wrong ID", "Released"), "", false},
		{"invalid historical id", custom, move(second, "Invalid ID", "Released"), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var statusReads atomic.Int32
			// Non-Signal fixture: serves Jira issue, changelog, and status reads.
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Date", "Sun, 08 Nov 2026 12:01:00 GMT")
				if strings.HasPrefix(r.URL.Path, "/rest/api/3/status/") {
					statusReads.Add(1)
				}
				switch r.URL.Path {
				case "/rest/api/3/myself":
					io.WriteString(w, `{"accountId":"acc-winton","timeZone":"UTC"}`)
				case "/rest/api/3/search/jql":
					io.WriteString(w, `{"issues":[{"key":"ENG-1"}],"isLast":true}`)
				case "/rest/api/3/issue/ENG-1":
					fields := r.URL.Query().Get("fields")
					if fields != "status,resolution,resolutiondate" && fields != "summary,status,assignee,priority,issuetype,duedate,resolution,project,resolutiondate" {
						t.Errorf("unexpected field list %q", fields)
					}
					// A newer update is never a substitute for the resolution timestamp.
					fmt.Fprintf(w, `{"key":"ENG-1","fields":{"summary":"private","updated":"2026-11-08T11:59:00.000+0000",%s}}`, tc.fields)
				case "/rest/api/3/issue/ENG-1/changelog":
					fmt.Fprintf(w, `{"values":[%s],"isLast":true}`, tc.history)
				case "/rest/api/3/issue/ENG-1/comment":
					io.WriteString(w, `{"comments":[],"total":0}`)
				case "/rest/api/3/status/101":
					io.WriteString(w, `{"id":"101","name":"In Review","statusCategory":{"key":"indeterminate"}}`)
				case "/rest/api/3/status/106":
					io.WriteString(w, `{"id":"106","name":"QA Passed","statusCategory":{"key":"done"}}`)
				case "/rest/api/3/status/107":
					http.NotFound(w, r)
				case "/rest/api/3/status/108":
					io.WriteString(w, `{"id":"999","name":"Active","statusCategory":{"key":"new"}}`)
				case "/rest/api/3/status/109":
					io.WriteString(w, `{"id":"109","name":"No Category","statusCategory":{"key":"undefined"}}`)
				case "/rest/api/3/status/110":
					io.WriteString(w, `{"id":"110","name":"Missing Category"}`)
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
			if string(col.Next) != "2026-11-08T12:01:00Z" {
				t.Fatalf("collection did not advance the cursor: %q", col.Next)
			}
			var normal []source.Item
			for _, it := range col.Items {
				if it.Type == source.Resolved {
					normal = append(normal, it)
				}
			}
			if (len(normal) == 1) != tc.inWindow {
				t.Fatalf("normal resolution: %+v", normal)
			}
			if tc.name == "outside window" && statusReads.Load() != 0 {
				t.Fatal("collection looked up the status of an out-of-window transition")
			}
			got, err := s.Resolve(ctx, "jira:ENG-1", "ask", TypeCommented)
			if err != nil || (len(got) == 1) != (tc.datedAt != "") || (tc.inWindow && !reflect.DeepEqual(normal, got)) {
				t.Fatalf("sweep = %+v, normal = %+v, err = %v", got, normal, err)
			}
			if len(got) != 0 {
				it := got[0]
				want, err := time.Parse("2006-01-02T15:04:05.000-0700", tc.datedAt)
				if err != nil || !it.OccurredAt.Equal(want) {
					t.Fatalf("sweep timestamp %v, want %v (%v)", it.OccurredAt, want, err)
				}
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

func TestStatusLookupLimitLeavesEvidenceUnknownWithoutPoisoningNextIssue(t *testing.T) {
	var reads atomic.Int32
	// Non-Signal fixture: serves Jira status IDs for the lookup budget test.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := strings.CutPrefix(r.URL.Path, "/rest/api/3/status/")
		if !ok {
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		reads.Add(1)
		fmt.Fprintf(w, `{"id":%q,"statusCategory":{"key":"done"}}`, id)
	}))
	defer srv.Close()
	s := newTest(t, srv)
	secret, err := s.creds()
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Clear()
	lookup := s.statusLookup(t.Context(), secret)
	for i := 1; i <= statusLookupLimit; i++ {
		if kind, err := lookup(fmt.Sprint(i)); err != nil || kind != statusTerminal {
			t.Fatalf("status %d: kind %v, err %v", i, kind, err)
		}
	}
	extra := fmt.Sprint(statusLookupLimit + 1)
	if kind, err := lookup(extra); err != nil || kind != statusUnknown || reads.Load() != statusLookupLimit {
		t.Fatalf("over limit: kind %v, err %v, reads %d", kind, err, reads.Load())
	}
	if kind, err := lookup("1"); err != nil || kind != statusTerminal || reads.Load() != statusLookupLimit {
		t.Fatalf("cached status: kind %v, err %v, reads %d", kind, err, reads.Load())
	}
	if kind, err := s.statusLookup(t.Context(), secret)(extra); err != nil || kind != statusTerminal || reads.Load() != statusLookupLimit+1 {
		t.Fatalf("next issue: kind %v, err %v, reads %d", kind, err, reads.Load())
	}
}
