package hubspot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/source"
)

const synthetic = "pat-synthetic-fixture"
const noteText = "NOTE CONTENT MUST STAY LOCAL"

var epoch = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

type fakeClock struct {
	at    time.Time
	waits []time.Duration
}

func (c *fakeClock) sleep(ctx context.Context, d time.Duration) error {
	c.at = c.at.Add(d)
	c.waits = append(c.waits, d)
	return ctx.Err()
}

type roundTripFunc func(*http.Request) (*http.Response, error)

// Non-Signal fixture: routes HubSpot reads to a loopback fake.
func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fixture(t *testing.T, kinds []string, handler http.HandlerFunc) (*Source, *fakeClock, *egresstest.Recorder) {
	t.Helper()
	// Non-Signal fixture: serves HubSpot reads only.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+synthetic {
			t.Error("missing or incorrect fixture credential")
		}
		w.Header().Set("Date", epoch.Format(http.TimeFormat))
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	local, _ := url.Parse(srv.URL)
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		r := req.Clone(req.Context())
		r.URL.Scheme, r.URL.Host = local.Scheme, local.Host
		return http.DefaultTransport.RoundTrip(r)
	})
	rec := egresstest.New(t, []string{Address}, egress.Guard([]string{Address}, rt))
	clock := &fakeClock{at: epoch}
	mem := keychain.NewMemory()
	mem.Put("source:hubspot", synthetic)
	s, err := New(Options{Portal: "12", Account: "OWNER@example.test", Identity: "hubspot:owner:42",
		Objects: kinds, Now: func() time.Time { return clock.at }, Sleep: clock.sleep,
		Token: func() (keychain.Secret, error) { return mem.Get("source:hubspot") }})
	if err != nil {
		t.Fatal(err)
	}
	s.SetHTTP(&http.Client{Transport: rec, Timeout: 5 * time.Second}) // intentionally no redirect protection here
	if mem.Reads() != 0 {
		t.Fatal("New opened the credential store")
	}
	return s, clock, rec
}

func writeJSON(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }

func bind(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case details:
		fmt.Fprint(w, `{"portalId":12,"uiDomain":"app-eu1.hubspot.com","timeZone":"America/Los_Angeles"}`)
	case owners + "/42":
		fmt.Fprint(w, `{"id":"42","userId":7,"email":"owner@example.test"}`)
	case owners + "/77":
		fmt.Fprint(w, `{"id":"77","userId":17,"email":"other@example.test"}`)
	case pipes + "deals":
		fmt.Fprint(w, `{"results":[{"id":"p","label":"Sales","stages":[{"id":"a","label":"New","metadata":{"isClosed":false,"probability":0.2}},{"id":"b","label":"Qualified","metadata":{"isClosed":"false","probability":"0.5"}},{"id":"c","label":"Won","metadata":{"isClosed":true,"probability":1}},{"id":"d","label":"Lost","metadata":{"isClosed":"true","probability":"0.0"}}]}]}`)
	case pipes + "tickets":
		fmt.Fprint(w, `{"results":[{"id":"p","label":"Support","stages":[{"id":"a","label":"Queued","metadata":{"ticketState":"OPEN"}},{"id":"b","label":"Done","metadata":{"ticketState":"CLOSED"}}]}]}`)
	default:
		return false
	}
	return true
}

func at(min int) time.Time { return epoch.Add(time.Duration(min) * time.Minute) }

func ch(value string, min int, user string) change {
	return change{Value: value, At: at(min), User: wireString(user)}
}

func hasFilter(in []filter, want filter) bool {
	return slices.ContainsFunc(in, func(f filter) bool { return reflect.DeepEqual(f, want) })
}

func row(id, owner string, updated time.Time, props map[string]string, histories map[string][]change) object {
	if props == nil {
		props = map[string]string{}
	}
	props[ownerProperty] = owner
	return object{ID: id, Updated: updated, Properties: props, History: histories}
}

func TestFirstRunReadsOnlyOpenState(t *testing.T) {
	rows := map[string][]object{
		"deals": {
			row("1", "42", at(-100), map[string]string{"pipeline": "p", "dealstage": "a"}, map[string][]change{ownerProperty: {ch("42", -100, "17")}}),
			row("2", "42", at(-90), map[string]string{"pipeline": "p", "dealstage": "c"}, nil),
			row("3", "77", at(-80), map[string]string{"pipeline": "p", "dealstage": "a"}, nil),
		},
		"tickets": {
			row("4", "42", at(-100), map[string]string{"hs_pipeline": "p", "hs_pipeline_stage": "a"}, map[string][]change{ownerProperty: {ch("42", -100, "7"), ch("77", -200, "17")}}),
			row("5", "42", at(-90), map[string]string{"hs_pipeline": "p", "hs_pipeline_stage": "b"}, nil),
		},
		"tasks": {
			row("6", "42", at(-100), map[string]string{taskStatus: "NOT_STARTED", taskDue: "2026-12-11T02:00:00Z", "hs_task_priority": "MEDIUM", "hs_task_type": "TODO"}, map[string][]change{ownerProperty: {ch("42", -100, "")}}),
			row("7", "42", at(-90), map[string]string{taskStatus: "COMPLETED"}, nil),
		},
		"notes": {
			row("8", "77", at(-8*24*60), map[string]string{noteBody: `<span data-at-mention="42">` + noteText + `</span>`}, nil),
			row("9", "42", at(-100), map[string]string{noteBody: `<span data-at-mention="42">` + noteText + `</span>`}, nil),
			row("10", "77", at(-90), map[string]string{noteBody: `<span data-at-mention="42">` + noteText + `</span>`}, nil),
			row("11", "77", at(-80), map[string]string{noteBody: `<span data-at-mention="420">` + noteText + `</span>`}, nil),
		},
	}
	s, _, rec := fixture(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if bind(w, r) {
			return
		}
		// Later responses cannot move the cursor, even if their server clocks disagree.
		w.Header().Set("Date", epoch.Add(2*time.Hour).Format(http.TimeFormat))
		for kind, rs := range rows {
			switch r.URL.Path {
			case objects + kind + "/search":
				var in searchInput
				_ = json.NewDecoder(r.Body).Decode(&in)
				wantLimit := 200
				if kind == "notes" {
					wantLimit = 50
				}
				if in.Limit != wantLimit || !slices.Equal(in.Sorts, []string{modified(kind)}) || len(in.Groups) != 1 {
					t.Errorf("bad %s search selector: limit %d, want %d", kind, in.Limit, wantLimit)
				}
				wantFilter := []filter{is(ownerProperty, "EQ", "42")}
				switch kind {
				case "deals":
					wantFilter = append(wantFilter, filter{Property: "dealstage", Op: "IN", Values: []string{"a", "b"}})
				case "tickets":
					wantFilter = append(wantFilter, filter{Property: "hs_pipeline_stage", Op: "IN", Values: []string{"a"}})
				case "tasks":
					wantFilter = append(wantFilter, is(taskStatus, "NEQ", "COMPLETED"))
				case "notes":
					wantFilter = []filter{is(modified(kind), "GTE", number(at(-7*24*60).UnixMilli()))}
				}
				if len(in.Groups) != 1 || !reflect.DeepEqual(in.Groups[0].Filters, wantFilter) {
					t.Errorf("wrong open-state filter for %s", kind)
				}
				writeJSON(w, map[string]any{"total": len(rs), "results": rs})
				return
			case objects + kind + "/batch/read":
				var in batchInput
				_ = json.NewDecoder(r.Body).Decode(&in)
				if !slices.Equal(in.History, []string{ownerProperty}) || slices.Contains(in.Properties, specs[kind].title[0]) {
					t.Error("first run read more than state and the ownership marker")
				}
				ret := []object{}
				for _, o := range rs {
					if slices.Contains(in.Inputs, readID{ID: o.ID}) {
						ret = append(ret, o)
					}
				}
				writeJSON(w, map[string]any{"status": "COMPLETE", "results": ret})
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, assoc) {
			fmt.Fprint(w, `{"status":"COMPLETE","results":[]}`)
			return
		}
		t.Errorf("unexpected first-run call: %s", r.URL.Path)
		http.NotFound(w, r)
	})
	got, err := s.Collect(t.Context(), nil)
	if err != nil || len(got.Items) != 4 || string(got.Next) != epoch.Format(time.RFC3339) {
		t.Fatalf("first pass: %v, %d items, next %q", err, len(got.Items), got.Next)
	}
	for _, it := range got.Items {
		if it.ObservedAt == nil || !it.ObservedAt.Equal(epoch) || it.Version == "" || it.Local != nil {
			t.Fatal("invalid first state marker")
		}
		switch it.Subject {
		case "hubspot:12:deal:1":
			if it.Type != "assigned" || !it.Addressed || it.Own || it.State["closed"] != "open" || it.Actor != "hubspot:user:17" || it.Version != number(at(-100).UnixMilli()) {
				t.Errorf("wrong deal: %+v", it)
			}
		case "hubspot:12:ticket:4":
			if !it.Own || it.Addressed || it.State["ticket_state"] != "open" {
				t.Errorf("wrong ticket: %+v", it)
			}
		case "hubspot:12:task:6":
			if it.Own || !it.Addressed || it.Actor != "" || it.State["due"] != "2026-12-10" || it.Priority != "medium" {
				t.Errorf("wrong task: %+v", it)
			}
		case "hubspot:12:note:10":
			if it.Native != "hubspot:note:10" || it.Key != "hubspot:12:mention:10" || it.Actor != "hubspot:user:17" || !it.Addressed {
				t.Errorf("wrong note: %+v", it)
			}
		default:
			t.Fatal("closed, unowned or old item was collected")
		}
	}
	if !slices.Equal(rec.Seen(), s.Hosts()) {
		t.Fatal("hosts do not match the fixture transport")
	}
}

func TestIncrementalChangesAndRepeatKeys(t *testing.T) {
	d := row("1", "42", at(0), map[string]string{"pipeline": "p", "dealstage": "c"}, map[string][]change{
		ownerProperty: {ch("42", -5, "17"), ch("77", -20, "17")},
		"dealstage":   {ch("c", -1, "17"), ch("b", -10, "7"), ch("a", -60, "")},
	})
	d.URL = "https://app.hubspot.com/contacts/12/deal/1"
	away := row("2", "77", at(0), nil, map[string][]change{ownerProperty: {ch("77", -5, ""), ch("42", -60, "17")}})
	unrelated := row("3", "77", at(0), nil, map[string][]change{ownerProperty: {ch("77", -5, "17")}})
	ticket := row("4", "42", at(0), map[string]string{"hs_pipeline": "p", "hs_pipeline_stage": "b", "hs_ticket_priority": "HIGH"}, map[string][]change{
		"hs_pipeline_stage": {ch("b", -2, ""), ch("a", -60, "17")}, ownerProperty: {ch("42", -60, "17")},
	})
	task := row("5", "42", at(0), map[string]string{taskStatus: "COMPLETED", "hs_task_priority": "LOW"}, map[string][]change{
		ownerProperty: {ch("42", -7, "7")}, taskStatus: {ch("COMPLETED", -1, "7"), ch("NOT_STARTED", -7, "7")},
		taskDue: {ch("", -3, ""), ch("2026-12-11T04:00:00Z", -4, "17")},
	})
	task.Created = at(-7)
	contact := row("6", "42", at(0), nil, map[string][]change{ownerProperty: {ch("42", -1, "17")}})
	company := row("7", "", at(0), nil, map[string][]change{ownerProperty: {ch("", -1, "7"), ch("42", -60, "17")}})
	note := row("8", "77", at(-2), map[string]string{noteBody: `<div><span data-at-mention="true" data-owner-id="42">` + noteText + `</span></div>`}, nil)
	owned := map[string][]object{"deals": {d}, "tickets": {ticket}, "tasks": {task}, "notes": {note}}
	all := map[string][]object{"deals": {d, away, unrelated}, "tickets": {ticket}, "contacts": {contact}, "companies": {company}}
	var titleCalls atomic.Int32
	s, _, _ := fixture(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if bind(w, r) {
			return
		}
		_, endpoint, _ := strings.Cut(r.URL.Path, objects)
		kind, op, _ := strings.Cut(endpoint, "/")
		if op == "search" {
			var in searchInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			want := []string{ownerProperty, modified(kind)}
			if kind == "notes" {
				want = []string{ownerProperty, noteBody, modified(kind)}
			}
			if !slices.Equal(in.Properties, want) || !slices.Equal(in.Sorts, []string{modified(kind)}) {
				t.Errorf("search properties overbroad for %s", kind)
			}
			rs := owned[kind]
			if hasFilter(in.Groups[0].Filters, is(assignedDate, "GTE", number(at(-15).UnixMilli()))) {
				if kind == "tasks" {
					t.Error("tasks tried unverified reassignment selector")
				}
				rs = all[kind]
			} else if kind != "notes" && !hasFilter(in.Groups[0].Filters, is(ownerProperty, "EQ", "42")) {
				t.Error("owned search was not bound to owner")
			}
			if rs == nil {
				rs = []object{}
			}
			writeJSON(w, map[string]any{"results": rs})
			return
		}
		if op == "batch/read" {
			var in batchInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			if slices.Equal(in.Properties, []string{"dealname"}) {
				titleCalls.Add(1)
				if !slices.Equal(in.Inputs, []readID{{ID: "1"}}) || len(in.History) != 0 {
					t.Error("title batch requested unrelated records or history")
				}
				fmt.Fprint(w, `{"results":[{"id":"1","properties":{"dealname":"Example company deal"}}]}`)
				return
			}
			if slices.Contains(in.Inputs, readID{ID: "2"}) && (!slices.Equal(in.Properties, []string{ownerProperty}) || !slices.Equal(in.History, []string{ownerProperty})) {
				t.Error("broad ownership batch requested other properties")
			}
			rs := all[kind]
			if kind == "tasks" {
				rs = owned[kind]
			}
			ret := []object{}
			for _, o := range rs {
				if slices.Contains(in.Inputs, readID{ID: o.ID}) {
					ret = append(ret, o)
				}
			}
			writeJSON(w, map[string]any{"results": ret})
			return
		}
		switch r.URL.Path {
		case assoc + "deals/batch/read":
			var in batchInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.Inputs[0].After == "" {
				fmt.Fprint(w, `{"results":[{"from":{"id":"8"},"to":[{"toObjectId":11}],"paging":{"next":{"after":"next-2","link":"https://different.example/"}}}]}`)
			} else if in.Inputs[0].After == "next-2" {
				fmt.Fprint(w, `{"results":[{"from":{"id":"8"},"to":[{"toObjectId":1}]}]}`)
			} else {
				t.Error("unexpected association page token")
			}
		case assoc + "tickets/batch/read":
			fmt.Fprint(w, `{"results":[{"from":{"id":"8"},"to":[{"toObjectId":4}]}]}`)
		case assoc + "companies/batch/read":
			fmt.Fprint(w, `{"results":[{"from":{"id":"8"},"to":[{"toObjectId":7}]}]}`)
		case assoc + "contacts/batch/read":
			w.WriteHeader(http.StatusMultiStatus)
			fmt.Fprint(w, `{"status":"COMPLETE","results":[],"numErrors":1,"errors":[{"category":"OBJECT_NOT_FOUND"}]}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	cursor := []byte(epoch.Format(time.RFC3339))
	a, err := s.Collect(t.Context(), cursor)
	if err != nil || len(a.Items) != 13 || titleCalls.Load() != 0 {
		t.Fatalf("incremental: %v, %d items, %d title requests", err, len(a.Items), titleCalls.Load())
	}
	s.SetTitles(func(it source.Item) bool { return it.Type == "stage_changed" && it.Addressed })
	b, err := s.Collect(t.Context(), cursor)
	if err != nil || len(b.Items) != len(a.Items) || titleCalls.Load() != 1 {
		t.Fatalf("repeat: %v, %d items, %d title requests", err, len(b.Items), titleCalls.Load())
	}
	seen := map[string]bool{}
	for i, it := range b.Items {
		if it.Key != a.Items[i].Key || seen[it.Key] || !strings.HasSuffix(it.Key, ":"+it.Version) || it.OccurredAt.Before(at(-15)) {
			t.Error("unstable, duplicate or out-of-window event")
		}
		seen[it.Key] = true
		if it.Type != "mentioned" && it.Native != "" || strings.Contains(it.EventTitle, "Example company") {
			t.Error("unexpected native or title content")
		}
		if it.Fields[FieldTitle] != "" && !(it.Type == "stage_changed" && it.Addressed && it.Fields[FieldTitle] == "Example company deal") {
			t.Error("title passed the wrong gate")
		}
		switch it.Type {
		case "unassigned":
			if it.Addressed || it.EventTitle != "Unassigned" || it.Subject == "hubspot:12:deal:2" && (it.Actor != "" || it.Own || it.State["owner"] != "hubspot:owner:77") {
				t.Errorf("unassignment: %+v", it)
			}
		case "stage_changed":
			if it.Own == it.Addressed || it.State["closed"] != "won" || it.Fields["url"] != d.URL || it.Fields["from_stage"]+" → "+it.Fields["to_stage"] != it.EventTitle {
				t.Errorf("stage change: %+v", it)
			}
		case "status_changed":
			if it.Own || !it.Addressed || it.Actor != "" || it.State["ticket_state"] != "closed" || it.Priority != "high" || it.EventTitle != "Queued → Done" {
				t.Errorf("status change: %+v", it)
			}
		case "created", "completed":
			if !it.Own || it.Addressed || it.Actor != "hubspot:user:7" || it.Priority != "low" {
				t.Errorf("task creation or completion: %+v", it)
			}
		case "due_changed":
			if it.Addressed || it.Own || it.EventTitle != "Due date set to 2026-12-10" && it.EventTitle != "Due date cleared" {
				t.Errorf("due change: %+v", it)
			}
		case "mentioned":
			data, _ := json.Marshal(it)
			if it.Local != nil || strings.Contains(string(data), noteText) || it.Subject != "hubspot:12:deal:1" || it.Actor != "hubspot:user:17" ||
				!slices.Equal(it.References, []string{"hubspot:12:deal:11", "hubspot:12:ticket:4", "hubspot:12:company:7"}) {
				t.Errorf("note projection is wrong: %+v", it)
			}
		}
	}
	if _, err := s.Collect(t.Context(), []byte("bad cursor")); !errors.Is(err, source.ErrClock) {
		t.Fatalf("bad cursor did not fail: %v", err)
	}
}

func TestCollectMentionsWhenAuthorCannotBeAttributed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"deleted owner", http.StatusNotFound, `{"category":"OBJECT_NOT_FOUND"}`, nil},
		{"archived owner", http.StatusOK, `{"id":"90","userId":7,"archived":true}`, nil},
		{"archived owner without user ID", http.StatusOK, `{"id":"90","archived":true}`, nil},
		{"missing user ID", http.StatusOK, `{"id":"90"}`, nil},
		{"invalid user ID", http.StatusOK, `{"id":"90","userId":-1}`, nil},
		{"temporary failure", http.StatusInternalServerError, `{}`, errRequest},
		{"rate limit", http.StatusTooManyRequests, `{"policyName":"DAILY"}`, source.ErrRateLimited},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := fixture(t, []string{"notes"}, func(w http.ResponseWriter, r *http.Request) {
				if bind(w, r) {
					return
				}
				switch {
				case r.URL.Path == objects+"notes/search":
					note := row("8", "90", at(-2), map[string]string{noteBody: `<span data-at-mention="42">` + noteText + `</span>`}, nil)
					writeJSON(w, searchReply{Total: 1, Results: []object{note}})
				case strings.HasPrefix(r.URL.Path, assoc):
					fmt.Fprint(w, `{"results":[]}`)
				case r.URL.Path == owners+"/90":
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
				default:
					t.Errorf("unexpected note request: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			})
			got, err := s.Collect(t.Context(), []byte(at(-4).Format(time.RFC3339)))
			if tc.want != nil {
				if !errors.Is(err, tc.want) || len(got.Items) != 0 || got.Next != nil {
					t.Fatalf("want failed pass, got %v, %d items, cursor %q", err, len(got.Items), got.Next)
				}
				return
			}
			if err != nil || len(got.Items) != 1 || string(got.Next) != epoch.Format(time.RFC3339) {
				t.Fatalf("collection: %v, %d items, cursor %q", err, len(got.Items), got.Next)
			}
			if it := got.Items[0]; it.Type != "mentioned" || it.Actor != "" || it.Own || !it.Addressed {
				t.Fatalf("want an unattributed mention, got %+v", it)
			}
		})
	}
}

func TestCollectMentionsOrdersNumericIDs(t *testing.T) {
	s, _, _ := fixture(t, []string{"notes"}, func(w http.ResponseWriter, r *http.Request) {
		if bind(w, r) {
			return
		}
		switch {
		case r.URL.Path == objects+"notes/search":
			var notes []object
			for _, id := range []string{"100", "99"} {
				notes = append(notes, row(id, "", at(-2), map[string]string{noteBody: `<span data-at-mention="42">` + noteText + `</span>`}, nil))
			}
			writeJSON(w, searchReply{Total: len(notes), Results: notes})
		case strings.HasPrefix(r.URL.Path, assoc):
			var in batchInput
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !slices.Equal(in.Inputs, []readID{{ID: "99"}, {ID: "100"}}) {
				t.Errorf("association inputs are not in numeric ID order: %v, %v", in.Inputs, err)
			}
			switch r.URL.Path {
			case assoc + "deals/batch/read", assoc + "tickets/batch/read":
				fmt.Fprint(w, `{"results":[{"from":{"id":"99"},"to":[{"toObjectId":100},{"toObjectId":99}]}]}`)
			default:
				fmt.Fprint(w, `{"results":[]}`)
			}
		default:
			t.Errorf("unexpected note request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	got, err := s.Collect(t.Context(), []byte(at(-4).Format(time.RFC3339)))
	if err != nil || len(got.Items) != 2 {
		t.Fatalf("collection: %v, %d items", err, len(got.Items))
	}
	a, b := got.Items[0], got.Items[1]
	if a.Key != "hubspot:12:mention:99" || b.Key != "hubspot:12:mention:100" || a.Subject != "hubspot:12:deal:99" ||
		!slices.Equal(a.References, []string{"hubspot:12:deal:100", "hubspot:12:ticket:99", "hubspot:12:ticket:100"}) {
		t.Fatalf("wrong subject, reference, or item order: %+v", got.Items)
	}
}

func TestMentionMarkup(t *testing.T) {
	for _, body := range []string{`<span data-at-mention="42">@x</span>`, `<SPAN data-at-mention data-owner-id='42'>@x</SPAN>`, `<p><br><span data-at-mention='42' data-name="@x">@x</span></p>`} {
		if !hasMention(body, "42") {
			t.Errorf("did not detect fixture markup %s", body)
		}
	}
	for _, body := range []string{
		`@x 42`, `<span data-at-mention="142">@x</span>`, `<div data-at-mention="42">@x</div>`, `<span data-owner-id="42">@x</span>`,
		`<!-- <span data-at-mention="42">@x</span> -->`, `&lt;span data-at-mention="42"&gt;`, `<pre><span data-at-mention="42"></span></pre>`,
		`<span data-at-mention="42" data-at-mention="41"></span>`, `<span data-at-mention="false" data-owner-id="42"></span>`,
		`<div title='<span data-at-mention="42">@x</span>'></div>`, `<script>const a='<span data-at-mention="42">'</script>`,
	} {
		if hasMention(body, "42") {
			t.Errorf("false positive on fixture %s", body)
		}
	}
}

func TestScopeBeforeCredentialAndRedirectRefusal(t *testing.T) {
	for _, target := range []string{Origin + owners + "/42", "https://elsewhere.example/credential"} {
		t.Run(target, func(t *testing.T) {
			s, _, rec := fixture(t, []string{"tasks"}, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != details {
					t.Error("followed same-origin redirect")
				}
				http.Redirect(w, r, target, http.StatusTemporaryRedirect)
			})
			secret, _ := s.token()
			defer secret.Clear()
			p := s.newPass(secret)
			for _, tc := range []struct{ method, target string }{
				{"GET", "https://elsewhere.example" + details}, {"GET", "http://api.hubapi.com" + details}, {"GET", Origin + ":444" + details},
				{"DELETE", Origin + details}, {"GET", Origin + details + "?anything=1"}, {"GET", Origin + owners + "/42?email=foo"},
				{"GET", Origin + owners + "?email=OWNER%40example.test"}, {"GET", Origin + owners + "/x"},
				{"POST", Origin + objects + "notes/batch/read"}, {"POST", Origin + objects + "deals/batch/update"},
				{"POST", Origin + objects + "tasks/%73earch"}, {"POST", Origin + objects + "tasks/search?archived=true"},
				{"GET", Origin + "/crm/v3/owners/42"}, {"DELETE", Origin + assoc + "deals/batch/read"},
			} {
				var out any
				if err := p.call(t.Context(), tc.method, tc.target, "", nil, &out); !errors.Is(err, source.ErrScope) {
					t.Errorf("not denied: %s %s: %v", tc.method, tc.target, err)
				}
			}
			for _, query := range []string{"?email=OWNER%40example.test&limit=1", "?email=OWNER%40example.test&email=a", "?email=other%40example.test"} {
				p.setup = true
				if err := p.allow("GET", Origin+owners+query); !errors.Is(err, source.ErrScope) {
					t.Error("setup query outside scope")
				}
			}
			if rec.Count() != 0 {
				t.Fatal("out-of-scope requests reached the transport")
			}
			if got, err := s.Collect(t.Context(), nil); !errors.Is(err, source.ErrScope) || got.Next != nil || rec.Count() != 1 {
				t.Fatalf("redirect not refused: %v, calls %d", err, rec.Count())
			}
		})
	}
}

func TestTrackedPropertyTypeBeforeValueReads(t *testing.T) {
	for _, badType := range []string{"string", "number", "phone"} {
		t.Run(badType, func(t *testing.T) {
			s, _, _ := fixture(t, []string{"contacts"}, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case properties + "contacts/lifecycle_step":
					fmt.Fprint(w, `{"name":"lifecycle_step","type":"enumeration"}`)
				case properties + "contacts/do_not_read":
					fmt.Fprintf(w, `{"name":"do_not_read","type":%q}`, badType)
				default:
					if !bind(w, r) {
						t.Error("read record data before all definitions were checked")
					}
				}
			})
			s.properties = []config.HubSpotProperty{{Object: "contacts", Name: "lifecycle_step"}, {Object: "contacts", Name: "do_not_read"}}
			got, err := s.Collect(t.Context(), []byte(epoch.Format(time.RFC3339)))
			if err != errPropertyType || got.Next != nil || len(got.Items) != 0 {
				t.Fatalf("unsupported tracker outcome: %+v, %v", got, err)
			}
		})
	}
}

func TestTrackedPropertyHistory(t *testing.T) {
	const life, end = "lifecycle_step", "agreement_end"
	const unmapped = "unmapped value must not leave the adapter"
	s, _, _ := fixture(t, []string{"contacts", "companies"}, func(w http.ResponseWriter, r *http.Request) {
		if bind(w, r) {
			return
		}
		switch r.URL.Path {
		case properties + "contacts/" + life:
			fmt.Fprint(w, `{"name":"lifecycle_step","type":"enumeration","label":"Lifecycle","options":[{"value":"booked","label":"Consult booked"},{"value":"signed","label":"Agreement signed"}]}`)
		case properties + "contacts/" + end, properties + "companies/" + end:
			fmt.Fprint(w, `{"name":"agreement_end","type":"date","label":"Agreement end"}`)
		case objects + "contacts/search", objects + "companies/search":
			var in searchInput
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				t.Error("invalid search")
			}
			kind := strings.Split(r.URL.Path, "/")[4]
			f := in.Groups[0].Filters
			var results []object
			if hasFilter(f, is(ownerProperty, "EQ", "42")) {
				if !hasFilter(f, is(modified(kind), "GTE", number(at(-15).UnixMilli()))) ||
					!slices.Equal(in.Properties, []string{ownerProperty, modified(kind)}) {
					t.Errorf("unscoped search: %+v", in)
				}
				results = []object{row("123", "42", epoch, nil, nil), row("124", "42", epoch, nil, nil)}
			} else {
				results = []object{row("125", "77", epoch, nil, nil)}
			}
			writeJSON(w, searchReply{Results: results})
		case objects + "contacts/batch/read", objects + "companies/batch/read":
			var in batchInput
			if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.Inputs) > 50 {
				t.Error("invalid batch")
			}
			if in.Inputs[0].ID == "125" {
				if !slices.Equal(in.Properties, []string{ownerProperty}) || !slices.Equal(in.History, in.Properties) {
					t.Error("broad search read tracked properties")
				}
				writeJSON(w, searchReply{Results: []object{row("125", "77", epoch, nil, nil)}})
				return
			}
			props := []string{ownerProperty, end}
			if strings.Contains(r.URL.Path, "/contacts/") {
				props = []string{ownerProperty, life, end}
			}
			if !slices.Equal(in.Properties, props) || !slices.Equal(in.History, in.Properties) {
				t.Errorf("unexpected property reads: %+v", in)
			}
			hist := map[string][]change{end: {ch("2026-12-15", -10, "17"), ch("", -1, "7")}}
			value := map[string]string{end: ""}
			if len(props) == 3 {
				hist[life] = []change{ch("retired", -30, "17"), ch("booked", -20, "17"), ch(unmapped, -13, "7"), ch(unmapped+" changed", -12, "7"),
					ch("booked", -11, "17"), ch("signed", -11, "7"), ch("signed", -5, "7"), ch("signed", -5, "17"),
					ch("signed", -4, "17"), ch("booked;"+unmapped, -2, "17"), ch("booked;"+unmapped, -1, "7"), ch("irrelevant-future", 1, "17")}
				value[life] = "booked;" + unmapped
			}
			writeJSON(w, searchReply{Results: []object{row("123", "42", epoch, value, hist), row("124", "77", epoch, nil, hist)}})
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})
	s.properties = []config.HubSpotProperty{{Object: "contacts", Name: life}, {Object: "contacts", Name: end}, {Object: "companies", Name: end}}
	cursor := []byte(epoch.Format(time.RFC3339))
	got, err := s.Collect(t.Context(), cursor)
	if err != nil || len(got.Items) != 7 {
		t.Fatalf("collect: %v %+v", err, got.Items)
	}
	if itemsJSON, err := json.Marshal(got.Items); err != nil || strings.Contains(string(itemsJSON), unmapped) {
		t.Fatalf("unmapped option escaped into a collected item (marshal error: %v)", err)
	}
	enum := map[int64]source.Item{}
	for _, it := range got.Items {
		if it.Fields["object_id"] != "123" || it.Fields["url"] == "" {
			t.Fatalf("not an owned record: %+v", it)
		}
		if it.Type == "property_changed" {
			enum[it.OccurredAt.UnixMilli()] = it
			if it.State["properties"] != "agreement_end=,lifecycle_step=Consult booked;(unknown option)" || it.Fields["property_name"] != life ||
				it.Key != it.Subject+":prop:"+life+":"+it.Version || it.Fields["property"] != "Lifecycle" {
				t.Errorf("enum fields: %+v", it)
			}
			continue
		}
		if it.Type != "date_changed" || it.Fields["property_name"] != end || !strings.Contains(it.Key, ":prop:"+end+":") {
			t.Fatalf("date event: %+v", it)
		}
		if it.OccurredAt.Equal(at(-1)) {
			if it.EventTitle != "Agreement end cleared" || it.DueAt != nil || it.Fields["to_value"] != "" || it.Fields["from_value"] != "2026-12-15" || !it.Own || it.Addressed {
				t.Errorf("clear: %+v", it)
			}
		} else if it.DueAt == nil || it.DueAt.Format(time.RFC3339Nano) != "2026-12-15T23:59:59.999-08:00" || it.Own || !it.Addressed {
			t.Errorf("date deadline or attribution: %+v", it)
		}
	}
	if own := enum[at(-13).UnixMilli()]; own.EventTitle != "Lifecycle: Consult booked → (unknown option)" || own.Fields["to_value"] != "(unknown option)" ||
		!own.Own || own.Addressed || own.Actor != "hubspot:user:7" {
		t.Errorf("own or unmapped option: %+v", own)
	}
	if tied := enum[at(-5).UnixMilli()]; tied.Actor != "" || tied.Own || !tied.Addressed || tied.Fields["from_value"] != "" || tied.Fields["to_value"] != "Agreement signed" {
		t.Errorf("tied updaters and ambiguous prior value: %+v", tied)
	}
	if other := enum[at(-2).UnixMilli()]; other.Fields["from_value"] != "Agreement signed" || other.Fields["to_value"] != "Consult booked;(unknown option)" ||
		other.Own || !other.Addressed || other.Actor != "hubspot:user:17" {
		t.Errorf("enum entry for another updater: %+v", other)
	}
	for _, minute := range []int{-12, -4, -1} {
		if _, ok := enum[at(minute).UnixMilli()]; ok {
			t.Errorf("an unchanged display generated an enum event at minute %d", minute)
		}
	}
	if repeat, err := s.Collect(t.Context(), cursor); err != nil || !reflect.DeepEqual(got.Items, repeat.Items) {
		t.Fatal("property change markers did not repeat")
	}
}

func TestTrackedDatesFirstRun(t *testing.T) {
	s, _, _ := fixture(t, []string{"contacts"}, func(w http.ResponseWriter, r *http.Request) {
		if bind(w, r) {
			return
		}
		switch r.URL.Path {
		case properties + "contacts/agreement_end":
			fmt.Fprint(w, `{"name":"agreement_end","type":"date","label":"Agreement end"}`)
		case properties + "contacts/deadline":
			fmt.Fprint(w, `{"name":"deadline","type":"datetime","label":"Deadline"}`)
		case properties + "contacts/lifecycle_step":
			fmt.Fprint(w, `{"name":"lifecycle_step","type":"enumeration"}`)
		case objects + "contacts/search":
			var in searchInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			f := in.Groups[0].Filters
			utc := epoch.Truncate(24 * time.Hour)
			if !hasFilter(f, is(ownerProperty, "EQ", "42")) || len(f) != 3 ||
				!(hasFilter(f, is("agreement_end", "GTE", number(utc.UnixMilli()))) && hasFilter(f, is("agreement_end", "LT", number(utc.AddDate(0, 0, 3).UnixMilli()))) ||
					hasFilter(f, is("deadline", "GTE", number(utc.Add(8*time.Hour).UnixMilli()))) && hasFilter(f, is("deadline", "LT", number(utc.Add(8*time.Hour).AddDate(0, 0, 3).UnixMilli())))) {
				t.Errorf("unexpected first search: %+v", f)
			}
			writeJSON(w, searchReply{Results: []object{row("1", "42", epoch, nil, nil), row("2", "42", epoch, nil, nil), row("3", "42", epoch, nil, nil)}})
		case objects + "contacts/batch/read":
			var in batchInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			if !slices.Equal(in.Properties, []string{ownerProperty, "agreement_end", "deadline"}) ||
				!slices.Equal(in.History, []string{"agreement_end", "deadline"}) || len(in.Inputs) != 3 {
				t.Errorf("first-run read includes other properties or duplicate IDs: %+v", in)
			}
			var rows []object
			for i, date := range []string{"2026-12-10", "2026-12-12", "2026-12-13"} {
				dt := "2026-12-10T05:00:00Z" // Previous day in Los Angeles; outside the window.
				if i == 0 {
					dt = "2026-12-13T05:00:00Z" // Dec 12 in Los Angeles.
				}
				rows = append(rows, row(strconv.Itoa(i+1), "42", epoch, map[string]string{"agreement_end": date, "deadline": dt},
					map[string][]change{"agreement_end": {ch(date, -120, "7"), ch("2026-12-01", -250, "17")}, "deadline": {ch(dt, -60, "17")}}))
			}
			writeJSON(w, searchReply{Results: rows})
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})
	if s.upcomingDays != 60 {
		t.Fatalf("default upcoming_days: %d", s.upcomingDays)
	}
	s.upcomingDays = 2
	s.properties = []config.HubSpotProperty{{Object: "contacts", Name: "agreement_end"}, {Object: "contacts", Name: "deadline"}, {Object: "contacts", Name: "lifecycle_step"}}
	got, err := s.Collect(t.Context(), nil)
	if err != nil || len(got.Items) != 3 {
		t.Fatalf("first run: %v %+v", err, got.Items)
	}
	for _, it := range got.Items {
		if it.Type != "date_changed" || it.Fields["object_id"] == "3" || strings.Contains(it.State["properties"], "lifecycle_step") {
			t.Fatalf("unexpected first-run item: %+v", it)
		}
		if it.Fields["property_name"] == "deadline" {
			if it.Fields["to_value"] != "2026-12-12" || it.Version != number(at(-60).UnixMilli()) ||
				it.DueAt == nil || it.DueAt.Format(time.RFC3339Nano) != "2026-12-12T23:59:59.999-08:00" {
				t.Errorf("first-run datetime: %+v", it)
			}
		} else if it.Version != number(at(-120).UnixMilli()) {
			t.Errorf("first-run date did not use latest history version: %+v", it)
		}
	}
}

func TestMarketingEmailLifecycle(t *testing.T) {
	const privateName, privateSubject, privateContent, privateFrom = "Private email name", "Private subject", "Private body", "Private sender"
	const perf = "/email/12/details/91/performance"
	published := epoch.Add(time.Hour)
	planned := published.Add(-time.Minute)
	var phase, reads atomic.Int32
	times := []time.Time{epoch, published, published.Add(emailDay), published.Add(7 * emailDay), published.Add(8 * emailDay)}
	record := func(id, state string, updated time.Time) map[string]any {
		return map[string]any{"id": id, "state": state, "name": privateName, "subject": privateSubject, "type": "BATCH_EMAIL",
			"content": map[string]any{"plainTextVersion": privateContent}, "from": map[string]any{"fromName": privateFrom},
			"updatedAt": updated, "updatedById": 17}
	}
	s, clock, rec := fixture(t, []string{"marketing_emails"}, func(w http.ResponseWriter, r *http.Request) {
		i := phase.Load()
		now := times[i]
		w.Header().Set("Date", now.Format(http.TimeFormat))
		if bind(w, r) {
			return
		}
		q := r.URL.Query()
		if r.Method != "GET" {
			t.Error("non-read request")
		}
		switch r.URL.Path {
		case emails:
			if q.Get("limit") != "25" || q.Get("archived") != "false" || q.Has("includeStats") {
				t.Errorf("unexpected list query: %v", q)
			}
			floor, err := time.Parse(time.RFC3339Nano, q.Get("updatedAfter"))
			if err != nil || floor.After(now.Add(-source.Lookback)) {
				t.Errorf("unexpected list window: %v", q)
			}
			if i < 2 && q.Get("after") == "" {
				draft := record("90", "DRAFT", now)
				noPublish := record("92", "PUBLISHED", now)
				noPublish["publishedAt"], noPublish["publishDate"] = "", planned
				writeJSON(w, map[string]any{"results": []any{draft, noPublish}, "paging": map[string]any{
					"next": map[string]any{"after": "page+2=", "link": "https://other.example.test/never"}}})
				return
			}
			if i < 2 {
				if q.Get("after") != "page+2=" {
					t.Errorf("used a paging link or changed the token: %v", q)
				}
				m := record("91", "SCHEDULED", at(-1))
				m["publishDate"] = planned
				if i == 1 {
					m["state"], m["publishedById"], m["publishedAt"], m["updatedAt"] = "PUBLISHED", "7", published, published
				}
				writeJSON(w, map[string]any{"results": []any{m}})
				return
			}
			// No email changed since the send, so the list cannot return it at either checkpoint.
			fmt.Fprint(w, `{"results":[]}`)
		case emails + "/91":
			reads.Add(1)
			if i < 2 || i > 3 || r.URL.RawQuery != "includeStats=true" {
				t.Errorf("unexpected checkpoint read: %d %v", i, q)
			}
			m := record("91", "PUBLISHED", published)
			m["publishedAt"], m["publishedById"], m["url"] = published, "7", "https://app.hubspot.com"+perf+"?x=private"
			m["stats"] = map[string]any{"counters": map[string]int{"sent": 45, "delivered": 44, "open": 40, "click": int(i), "bounce": 1, "unsubscribe": 0, "other": 13}}
			writeJSON(w, m)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})
	rule := &rules.Rule{Tier: rules.Send, Match: rules.Match{Type: &rules.Matcher{Kind: rules.Exact, Pattern: "email_stats"}}, Fields: []string{FieldTitle}}
	gate := &rules.File{Rules: []*rules.Rule{rule}}
	s.SetTitles(func(it source.Item) bool { return gate.ListsForItem(it, FieldTitle) })

	var cursor []byte
	want := []string{"email_scheduled", "email_sent", "email_stats", "email_stats"}
	for i := range times {
		phase.Store(int32(i))
		clock.at = times[i]
		old := cursor
		got, err := s.Collect(t.Context(), old)
		if err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
		cursor = got.Next
		if i == 4 {
			if len(got.Items) != 0 || reads.Load() != 4 {
				t.Fatalf("read or emitted an already completed checkpoint: items=%+v reads=%d", got.Items, reads.Load())
			}
			break
		}
		if len(got.Items) != 1 || got.Items[0].Type != want[i] {
			t.Fatalf("pass %d item types: %+v", i, got.Items)
		}
		it := got.Items[0]
		if it.Subject != "hubspot:12:email:91" || it.Fields["object_id"] != "91" || it.Fields["object_type"] != "email" || it.Fields["email_type"] != "BATCH_EMAIL" {
			t.Errorf("email fields: %+v", it)
		}
		version := number(published.UnixMilli())
		if i == 0 {
			version = number(planned.UnixMilli())
			if it.Own || it.Actor != "hubspot:user:17" || it.State["state"] != "SCHEDULED" || it.Fields["url"] != "https://app-eu1.hubspot.com"+perf {
				t.Errorf("scheduled item: %+v", it)
			}
		} else if !it.Own || it.Actor != "hubspot:user:7" || it.State["state"] != "PUBLISHED" || !it.OccurredAt.Equal(times[i]) {
			t.Errorf("sent or stats item: %+v", it)
		}
		if i >= 2 {
			version = map[int]string{2: "1d", 3: "7d"}[i]
			if it.Key != it.Subject+":"+number(published.UnixMilli())+":stats:"+version || it.Fields[FieldTitle] != privateName ||
				it.Fields["url"] != "https://app.hubspot.com"+perf || !reflect.DeepEqual(it.State, map[string]string{
				"state": "PUBLISHED", "sent": "45", "delivered": "44", "opened": "40", "clicked": strconv.Itoa(i), "bounced": "1", "unsubscribed": "0"}) {
				t.Errorf("stats fields: %+v", it)
			}
		}
		wire, _ := json.Marshal(it)
		for _, text := range []string{privateSubject, privateContent, privateFrom} {
			if strings.Contains(string(wire)+string(cursor), text) {
				t.Fatal("email content escaped into an item or cursor")
			}
		}
		if strings.Contains(string(cursor)+it.EventTitle, privateName) || i < 2 && (strings.Contains(string(wire), privateName) || it.Local != nil) || it.Version != version {
			t.Errorf("email title gate or marker: %+v", it)
		}
		if repeat, err := s.Collect(t.Context(), old); err != nil || len(repeat.Items) != 1 || repeat.Items[0].Key != it.Key {
			t.Fatalf("pass %d did not repeat the same marker: %+v %v", i, repeat.Items, err)
		}
	}
	if !slices.Equal(rec.Seen(), s.Hosts()) {
		t.Fatalf("visited undeclared hosts: %v", rec.Seen())
	}
}

func TestMarketingEmailDelayedAndImmediateSends(t *testing.T) {
	const scheduledID, immediateID, baselineID, unseenID = "91", "92", "93", "94"
	planned, published, immediate := at(18), at(20), at(25)
	firstPublication, unseenPublication := at(-20), epoch.Add(-8*emailDay)
	times := []time.Time{epoch, at(60), at(90), immediate.Add(emailDay), immediate.Add(7 * emailDay), immediate.Add(8 * emailDay)}
	var phase, reads atomic.Int32
	publication := func(id string, published, updated time.Time) map[string]any {
		return map[string]any{"id": id, "state": "PUBLISHED", "publishedAt": published, "updatedAt": updated}
	}
	s, clock, _ := fixture(t, []string{"marketing_emails"}, func(w http.ResponseWriter, r *http.Request) {
		i := phase.Load()
		now := times[i]
		w.Header().Set("Date", now.Format(http.TimeFormat))
		if bind(w, r) {
			return
		}
		switch r.URL.Path {
		case emails:
			rows := []map[string]any{publication(baselineID, firstPublication, now)}
			switch i {
			case 0:
				rows = append(rows, map[string]any{"id": scheduledID, "state": "SCHEDULED", "publishDate": planned, "updatedAt": now})
			case 1:
				rows = append(rows, map[string]any{"id": scheduledID, "state": "PROCESSING", "updatedAt": now})
			case 2:
				floor, err := time.Parse(time.RFC3339, r.URL.Query().Get("updatedAfter"))
				if err != nil || !floor.Equal(times[1].Add(-source.Lookback)) || !immediate.Before(floor) || !published.Before(floor) {
					t.Errorf("fixture did not put both publications outside the update lookback: %v %v", floor, err)
				}
				rows = append(rows, publication(scheduledID, published, now), publication(immediateID, immediate, now), publication(unseenID, unseenPublication, now))
			case 5:
				rows = append(rows, publication(scheduledID, published, now), publication(immediateID, immediate, now))
			}
			writeJSON(w, map[string]any{"results": rows})
		case emails + "/" + scheduledID, emails + "/" + immediateID:
			reads.Add(1)
			if i != 3 && i != 4 || r.URL.RawQuery != "includeStats=true" {
				t.Errorf("checkpoint read outside its pass: %d %s", i, r.URL.String())
			}
			id := strings.TrimPrefix(r.URL.Path, emails+"/")
			stamp := published
			if id == immediateID {
				stamp = immediate
			}
			writeJSON(w, publication(id, stamp, times[2]))
		default:
			t.Errorf("unexpected request (including any checkpoint for a baseline send): %s", r.URL.Path)
		}
	})
	sentKey := func(id string, at time.Time) string {
		return "hubspot:12:email:" + id + ":sent:" + number(at.UnixMilli())
	}
	statsKey := func(id, days string, at time.Time) string {
		return "hubspot:12:email:" + id + ":" + number(at.UnixMilli()) + ":stats:" + days
	}
	wantKeys := [][]string{
		{"hubspot:12:email:91:scheduled:" + number(planned.UnixMilli())}, nil,
		{sentKey(scheduledID, published), sentKey(immediateID, immediate)},
		{statsKey(scheduledID, "1d", published), statsKey(immediateID, "1d", immediate)},
		{statsKey(scheduledID, "7d", published), statsKey(immediateID, "7d", immediate)}, nil,
	}
	keys := func(got source.Collected) []string {
		var out []string
		for _, it := range got.Items {
			out = append(out, it.Key)
		}
		return out
	}
	var cursor []byte
	for i, now := range times {
		phase.Store(int32(i))
		clock.at = now
		got, err := s.Collect(t.Context(), cursor)
		if err != nil || !slices.Equal(keys(got), wantKeys[i]) {
			t.Fatalf("pass %d: keys = %v, want %v, error = %v", i, keys(got), wantKeys[i], err)
		}
		_, state, err := s.readCursor(got.Next)
		if err != nil || !state.FirstObserved.Equal(epoch) {
			t.Fatalf("pass %d lost the first-run cutoff: %+v, %v", i, state, err)
		}
		if c := state.Sent[baselineID]; !c.PublishedAt.Equal(firstPublication) || !c.nextDue().IsZero() {
			t.Fatalf("first-run send was not marked with no checkpoints due: %+v", c)
		}
		if i == 1 && !state.Scheduled[scheduledID].Equal(planned) {
			t.Fatal("processing cleared the schedule marker")
		}
		if i == 2 {
			if c := state.Sent[unseenID]; !c.PublishedAt.Equal(unseenPublication) || !c.nextDue().IsZero() {
				t.Fatalf("later discovery of a pre-first-run send enabled checkpoints: %+v", c)
			}
			if retry, err := s.Collect(t.Context(), cursor); err != nil || !slices.Equal(keys(retry), wantKeys[i]) {
				t.Fatalf("send keys changed on retry: %v, %v", keys(retry), err)
			}
		}
		cursor = got.Next
	}
	if reads.Load() != 4 {
		t.Fatalf("checkpoint detail reads = %d, want 4", reads.Load())
	}
}

func TestMarketingEmailEnableWithExistingHubSpotCursor(t *testing.T) {
	var nextPass atomic.Bool
	published := at(-45)
	s, clock, _ := fixture(t, []string{"marketing_emails"}, func(w http.ResponseWriter, r *http.Request) {
		later := nextPass.Load()
		if later {
			w.Header().Set("Date", epoch.Add(emailDay).Format(http.TimeFormat))
		}
		if bind(w, r) {
			return
		}
		if r.URL.Path != emails {
			t.Errorf("unexpected request for pre-opt-in email: %s", r.URL.Path)
			return
		}
		if later {
			fmt.Fprint(w, `{"results":[]}`)
			return
		}
		if floor := r.URL.Query().Get("updatedAfter"); floor != at(-16).Format(time.RFC3339) {
			t.Errorf("opt-in changed the existing incremental update window: %s", floor)
		}
		writeJSON(w, map[string]any{"results": []map[string]any{
			{"id": "93", "state": "PUBLISHED", "publishedAt": published, "updatedAt": at(-2)},
			{"id": "94", "state": "SCHEDULED", "publishDate": at(-1), "updatedAt": at(-2)},
		}})
	})
	got, err := s.Collect(t.Context(), []byte(at(-1).Format(time.RFC3339)))
	if err != nil || len(got.Items) != 0 {
		t.Fatalf("opt-in backfilled old activity: %+v, %v", got.Items, err)
	}
	_, state, err := s.readCursor(got.Next)
	if c := state.Sent["93"]; err != nil || !state.FirstObserved.Equal(epoch) || !c.PublishedAt.Equal(published) || !c.nextDue().IsZero() {
		t.Fatalf("opt-in did not seed the cutoff and existing send: %+v, %v", state, err)
	}
	nextPass.Store(true)
	clock.at = epoch.Add(emailDay)
	if later, err := s.Collect(t.Context(), got.Next); err != nil || len(later.Items) != 0 {
		t.Fatalf("pre-opt-in send generated a checkpoint: %+v, %v", later.Items, err)
	}
}

func TestMarketingEmailCursorPruneCapAndStale(t *testing.T) {
	var phase, detailReads atomic.Int32
	s, clock, _ := fixture(t, []string{"marketing_emails"}, func(w http.ResponseWriter, r *http.Request) {
		i := phase.Load()
		w.Header().Set("Date", epoch.Add(time.Duration(i)*emailDay).Format(http.TimeFormat))
		if bind(w, r) {
			return
		}
		switch r.URL.Path {
		case emails:
			if i != 0 {
				fmt.Fprint(w, `{"results":[]}`)
				return
			}
			pg, _ := strconv.Atoi(r.URL.Query().Get("after"))
			var rows []map[string]any
			for index := pg * 25; index < min(pg*25+25, 201); index++ {
				published := epoch.Add(time.Duration(index-201) * time.Second)
				rows = append(rows, map[string]any{"id": strconv.Itoa(100 + index), "state": "SENT", "publishedAt": published, "updatedAt": published})
			}
			page := map[string]any{"results": rows}
			if pg < 8 {
				page["paging"] = map[string]any{"next": map[string]string{"after": strconv.Itoa(pg + 1)}}
			}
			writeJSON(w, page)
		case emails + "/101":
			detailReads.Add(1)
			w.WriteHeader(404)
		case emails + "/103":
			detailReads.Add(1)
			fmt.Fprint(w, `{"id":"103","state":"DRAFT"}`)
		case emails + "/104":
			detailReads.Add(1)
			writeJSON(w, map[string]any{"id": "104", "state": "PUBLISHED", "publishedAt": at(5)})
		default:
			t.Errorf("queried an expired, evicted or completed cursor entry: %s", r.URL.Path)
		}
	})
	var logs []string
	s.log = func(code string) { logs = append(logs, code) }
	encode := func(now time.Time, state emailCursorState) []byte {
		b, err := json.Marshal(emailCursor{Portal: s.portal, Stamp: now.Format(time.RFC3339), Email: state})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	got, err := s.Collect(t.Context(), encode(epoch, emailCursorState{FirstObserved: at(-60), Sent: map[string]checkpoints{
		"88": {PublishedAt: epoch.Add(-38 * emailDay)},
	}}))
	if err != nil || !slices.Equal(logs, []string{checkpointCapCode}) {
		t.Fatalf("cap or log code: %v %v", err, logs)
	}
	_, state, err := s.readCursor(got.Next)
	if err != nil || len(state.Sent) != 200 || !state.Sent["88"].PublishedAt.IsZero() || !state.Sent["300"].PublishedAt.IsZero() ||
		state.Sent["100"].PublishedAt.IsZero() || state.Sent["101"].PublishedAt.IsZero() {
		t.Fatalf("cap or prune kept wrong entries: %v count=%d", err, len(state.Sent))
	}
	// Only entries that still owe a checkpoint may be read. Each detail invalidates its marker.
	phase.Store(1)
	clock.at = epoch.Add(emailDay)
	got, err = s.Collect(t.Context(), encode(epoch, emailCursorState{FirstObserved: state.FirstObserved, Sent: map[string]checkpoints{
		"101": state.Sent["101"], "102": {PublishedAt: state.Sent["102"].PublishedAt, Day1: true, Day7: true},
		"103": state.Sent["103"], "104": state.Sent["104"],
	}}))
	if err != nil || len(got.Items) != 0 || detailReads.Load() != 3 {
		t.Fatalf("stale detail handling: %+v %v, reads %d", got.Items, err, detailReads.Load())
	}
	_, state, err = s.readCursor(got.Next)
	if err != nil || len(state.Sent) != 1 || !state.Sent["102"].Day7 {
		t.Fatalf("stale details did not drop cursor entries: %+v %v", state.Sent, err)
	}
	if later, err := s.Collect(t.Context(), got.Next); err != nil || len(later.Items) != 0 || detailReads.Load() != 3 {
		t.Fatalf("dropped checkpoints were read again: %+v %v, reads %d", later.Items, err, detailReads.Load())
	}
}

func TestMarketingEmailCursorEvictionPriority(t *testing.T) {
	s := emailCursorState{
		Scheduled: map[string]time.Time{"1": at(10), "2": at(100)},
		Sent: map[string]checkpoints{
			"3": {PublishedAt: epoch.Add(-10 * emailDay), Day1: true, Day7: true},
			"4": {PublishedAt: epoch.Add(-8 * emailDay), Day1: true, Day7: true},
			"5": {PublishedAt: epoch.Add(-3 * emailDay), Day1: true}, // Latest next deadline (+4d) despite older publication.
			"6": {PublishedAt: epoch.Add(-emailDay)},                 // Earliest pending checkpoint, due now.
		},
	}
	for i := 0; i < emailCursorLimit-5; i++ {
		s.Sent[strconv.Itoa(100+i)] = checkpoints{PublishedAt: epoch}
	}
	if !s.trim() || !s.Scheduled["2"].IsZero() || !s.Scheduled["1"].Equal(at(10)) || len(s.Sent) != emailCursorLimit-1 {
		t.Fatal("overflow did not discard just the furthest scheduled marker")
	}
	s.Sent["7"] = checkpoints{PublishedAt: epoch}
	s.Sent["8"] = checkpoints{PublishedAt: epoch}
	if !s.trim() || len(s.Scheduled) != 0 || !s.Sent["3"].PublishedAt.IsZero() || s.Sent["4"].PublishedAt.IsZero() {
		t.Fatal("overflow did not discard the remaining schedule and the oldest completed checkpoint first")
	}
	s.Sent["9"] = checkpoints{PublishedAt: epoch}
	s.Sent["10"] = checkpoints{PublishedAt: epoch}
	if !s.trim() || len(s.Sent) != emailCursorLimit || !s.Sent["4"].PublishedAt.IsZero() || !s.Sent["5"].PublishedAt.IsZero() ||
		!s.Sent["6"].nextDue().Equal(epoch) {
		t.Fatal("overflow did not preserve the pending checkpoint with the earliest deadline")
	}
}

func TestMarketingEmailAndPropertyEgress(t *testing.T) {
	s, _, rec := fixture(t, []string{"marketing_emails"}, func(w http.ResponseWriter, r *http.Request) {
		if bind(w, r) {
			return
		}
		switch r.URL.Path {
		case properties + "companies/agreement_end":
			fmt.Fprint(w, `{"name":"agreement_end","type":"date"}`)
		case emails:
			w.WriteHeader(403)
			fmt.Fprint(w, `{"category":"MISSING_SCOPES","context":{"missingScopes":["marketing.email.write","`+synthetic+`"]}}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})
	s.properties = []config.HubSpotProperty{{Object: "companies", Name: "agreement_end"}}
	signalOrigin, _ := url.Parse("https://signal.example.test")
	inventory := egress.List(signalOrigin, []source.Source{s})
	if want := []string{"GET /crm/properties/2026-09/companies/agreement_end",
		"GET /marketing/emails/2026-09?limit={limit}&updatedAfter={date-time}&after={after}&includeStats={boolean}&archived={boolean}",
		"GET /marketing/emails/2026-09/{id}?includeStats=true"}; len(inventory) != 2 || inventory[0].Address != Address ||
		!slices.Equal(inventory[0].Routes, slices.Sorted(slices.Values(s.EgressRoutes()))) ||
		!slices.Equal(s.EgressRoutes()[len(routes):], want) {
		t.Fatalf("egress inventory: %v", inventory)
	}
	dflt, err := New(Options{Portal: "12", Account: "owner@example.test"})
	if err != nil || len(dflt.EgressRoutes()) != len(routes) || slices.Contains(dflt.kinds, "marketing_emails") {
		t.Fatal("email collection or routes were not opt-in")
	}
	secret, _ := s.token()
	defer secret.Clear()
	p := s.newPass(secret)
	p.checkpointDue = map[string]bool{"40": true}
	const base = "?limit=2&updatedAfter=2026-12-09T09:00:00Z"
	for _, path := range []string{properties + "companies/not_configured", properties + "contacts/agreement_end",
		properties + "companies/agreement_end?archived=false", properties + "companies/agreement_end?",
		emails, emails + base + "&campaign=any", emails + base + "&includeStats=1", emails + base + "&archived=maybe",
		emails + base + "&limit=3", emails + base + "&after=https://example.test/", emails + "?limit=2&updatedAfter=invalid",
		emails + "/41?includeStats=true", emails + "/40?includeStats=false", emails + "/40?includeStats=true&archived=false"} {
		var out any
		if err := p.get(t.Context(), path, "", &out); !errors.Is(err, source.ErrScope) {
			t.Errorf("route was not refused: %s: %v", path, err)
		}
	}
	if rec.Count() != 0 || p.allow("GET", Origin+emails+base+"&includeStats=true&archived=false") != nil || p.allow("GET", Origin+emails+"/40?includeStats=true") != nil {
		t.Fatal("allowlist missed a required route or passed disallowed requests to the transport")
	}
	got, err := s.Collect(t.Context(), nil)
	if !errors.Is(err, source.ErrUnauthorized) || err.Error() != "hubspot: missing required scopes: marketing.email.read" || got.Next != nil || len(got.Items) != 0 {
		t.Fatalf("missing scope message or cursor: %v", err)
	}
}

func TestErrorsNeverAdvanceCursor(t *testing.T) {
	for _, tc := range []struct {
		label string
		path  string
		code  int
		body  string
		want  error
	}{
		{"unauthorized", details, 401, `{"message":"` + synthetic + `"}`, source.ErrUnauthorized},
		{"scopes", owners + "/42", 403, `{"category":"MISSING_SCOPES","errors":[{"context":{"requiredScopes":["crm.objects.owners.read","` + synthetic + `"]}}]}`, source.ErrUnauthorized},
		{"wrong portal", details, 200, `{"portalId":4321}`, source.ErrIdentity},
		{"wrong owner", owners + "/42", 200, `{"id":"42","userId":7,"email":"wrong@example.test"}`, source.ErrIdentity},
		{"archived owner", owners + "/42", 200, `{"id":"42","userId":7,"email":"owner@example.test","archived":true}`, source.ErrIdentity},
		{"failed search", objects + "contacts/search", 500, noteText, errRequest},
		{"bare forbidden", objects + "contacts/search", 403, noteText, errRequest},
		{"clock jump", details, 200, `{"portalId":12}`, source.ErrClock},
	} {
		t.Run(tc.label, func(t *testing.T) {
			s, _, _ := fixture(t, []string{"contacts"}, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == tc.path {
					if tc.label == "clock jump" {
						w.Header().Set("Date", epoch.Add(time.Hour+time.Second).Format(http.TimeFormat))
					}
					w.WriteHeader(tc.code)
					_, _ = io.WriteString(w, tc.body)
				} else if !bind(w, r) {
					t.Error("continued after a failed read")
				}
			})
			got, err := s.Collect(t.Context(), []byte(epoch.Format(time.RFC3339)))
			if !errors.Is(err, tc.want) || got.Next != nil || len(got.Items) != 0 || strings.Contains(err.Error(), synthetic) || strings.Contains(err.Error(), noteText) {
				t.Fatalf("unexpected pass outcome: %v, %+v", err, got)
			}
		})
	}
}

func Test429PoliciesAndPacing(t *testing.T) {
	for _, policy := range []string{"TEN_SECONDLY_ROLLING", "", "DAILY"} {
		t.Run(policy, func(t *testing.T) {
			var n atomic.Int32
			s, clk, rec := fixture(t, []string{"contacts"}, func(w http.ResponseWriter, r *http.Request) {
				if bind(w, r) {
					return
				}
				attempt := n.Add(1)
				if attempt <= 3 {
					w.WriteHeader(429)
					writeJSON(w, map[string]string{"policyName": policy, "message": noteText})
					return
				}
				fmt.Fprint(w, `{"results":[]}`)
			})
			cursor := []byte(at(1).Format(time.RFC3339))
			got, err := s.Collect(t.Context(), cursor)
			if !errors.Is(err, source.ErrRateLimited) || source.LimitOf(err).Reason != policy || got.Next != nil {
				t.Fatalf("429 yielded %+v, %v", got, err)
			}
			if policy == "DAILY" {
				count := rec.Count()
				clk.at = time.Date(2026, 12, 11, 7, 59, 59, 0, time.UTC)
				if _, err := s.Collect(t.Context(), cursor); !errors.Is(err, source.ErrRateLimited) || rec.Count() != count {
					t.Fatal("DAILY pause did not block requests until local midnight")
				}
				clk.at = clk.at.Add(time.Second)
				if _, err := s.Collect(t.Context(), cursor); !errors.Is(err, source.ErrRateLimited) || n.Load() != 2 {
					t.Fatal("DAILY pause did not reopen at midnight")
				}
				return
			}
			count := 0
			for _, d := range clk.waits {
				if d == 10*time.Second {
					count++
				}
			}
			if n.Load() != 3 || count != 2 {
				t.Fatalf("retry policy: %d attempts, waits %v", n.Load(), clk.waits)
			}
			got, err = s.Collect(t.Context(), cursor)
			if err != nil || string(got.Next) != string(cursor) {
				t.Fatalf("successful date must not go backwards: %+v, %v", got, err)
			}
		})
	}
	var n atomic.Int32
	s, clk, rec := fixture(t, []string{"contacts"}, func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) == 1 {
			w.WriteHeader(429)
			fmt.Fprint(w, `{"policyName":"DAILY"}`)
			return
		}
		fmt.Fprint(w, `{"portalId":1}`)
	})
	_, _ = s.Collect(t.Context(), nil)
	clk.at = epoch.Add(time.Hour - time.Second)
	if _, err := s.Collect(t.Context(), nil); !errors.Is(err, source.ErrRateLimited) || rec.Count() != 1 {
		t.Fatal("unknown-zone daily limit did not pause for an hour")
	}
	clk.at = epoch.Add(time.Hour)
	if _, err := s.Collect(t.Context(), nil); !errors.Is(err, source.ErrIdentity) || rec.Count() != 2 {
		t.Fatal("unknown-zone daily limit did not reopen")
	}
}

func TestSearchPagesAdvanceBoundWithoutLosingTimestampTies(t *testing.T) {
	var eq, gt atomic.Int32
	s, clk, rec := fixture(t, []string{"contacts"}, func(w http.ResponseWriter, r *http.Request) {
		var in searchInput
		_ = json.NewDecoder(r.Body).Decode(&in)
		if len(in.Groups) != 1 || !slices.Equal(in.Sorts, []string{"lastmodifieddate"}) || in.Limit != pageSize || r.URL.RawQuery != "" {
			t.Error("invalid search request")
		}
		x := in.Groups[0].Filters
		switch {
		case hasFilter(x, is("lastmodifieddate", "EQ", number(epoch.UnixMilli()))):
			eq.Add(1)
			writeJSON(w, map[string]any{"total": 2, "results": []object{{ID: "9800", Updated: epoch}, {ID: "9801", Updated: epoch}}})
		case hasFilter(x, is("lastmodifieddate", "GT", number(epoch.UnixMilli()))):
			gt.Add(1)
			writeJSON(w, map[string]any{"total": 1, "results": []object{{ID: "9802", Updated: at(1)}}})
		default:
			offset, _ := time.ParseDuration(in.After + "s")
			from := int(offset.Seconds())
			if from >= 9800 {
				t.Error("paged to the cap instead of advancing the bound")
			}
			rs := make([]object, pageSize)
			for i := range rs {
				rs[i] = object{ID: number(int64(from + i + 1)), Updated: epoch.Add(-time.Second)}
			}
			if from+pageSize == 9800 {
				rs[len(rs)-1].Updated = epoch
			}
			writeJSON(w, map[string]any{"results": rs, "total": 10001, "paging": map[string]any{"next": map[string]any{"after": from + pageSize, "link": "https://other.example"}}})
		}
	})
	secret, _ := s.token()
	defer secret.Clear()
	p := s.newPass(secret)
	m := map[string]int{}
	err := p.search(t.Context(), "contacts", []string{ownerProperty}, []filter{is(ownerProperty, "EQ", "42")}, func(o object) error {
		m[o.ID]++
		return nil
	})
	if err != nil || eq.Load() != 1 || gt.Load() != 1 || len(m) != 9802 || m["9800"] != 1 || rec.Count() != 51 {
		t.Fatalf("boundary read: %v, %d records, %d requests", err, len(m), rec.Count())
	}
	if d := clk.at.Sub(epoch); d != 50*250*time.Millisecond {
		t.Fatalf("search paced at %v for 51 requests", d)
	}
}

func taskHistoryFixture(t *testing.T, rows []object) (*Source, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	searches, batches := new(atomic.Int32), new(atomic.Int32)
	byID := make(map[string]object, len(rows))
	for _, o := range rows {
		byID[o.ID] = o
	}
	s, _, _ := fixture(t, []string{"tasks"}, func(w http.ResponseWriter, r *http.Request) {
		if bind(w, r) {
			return
		}
		switch r.URL.Path {
		case objects + "tasks/search":
			var in searchInput
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Limit != 200 {
				t.Error("invalid task search")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			offset := int(searches.Add(1)-1) * 200
			if offset >= len(rows) || offset == 0 && in.After != "" || offset != 0 && in.After != number(int64(offset)) {
				t.Error("search did not follow the expected paging token")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			end := min(offset+200, len(rows))
			out := searchReply{Total: len(rows), Results: make([]object, 0, end-offset)}
			for _, o := range rows[offset:end] {
				out.Results = append(out.Results, row(o.ID, o.Properties[ownerProperty], o.Updated, nil, nil))
			}
			if end < len(rows) {
				out.Paging.Next.After = wireString(number(int64(end)))
			}
			writeJSON(w, out)
		case objects + "tasks/batch/read":
			var in batchInput
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in.History) == 0 {
				t.Error("expected a task history batch")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			batches.Add(1)
			if len(in.Inputs) > 50 {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"category":"VALIDATION_ERROR"}`)
				return
			}
			out := make([]object, 0, len(in.Inputs))
			for _, input := range in.Inputs {
				o, ok := byID[input.ID]
				if !ok {
					t.Error("requested an ID that was not in the search")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				out = append(out, o)
			}
			writeJSON(w, map[string]any{"status": "COMPLETE", "results": out})
		default:
			t.Errorf("unexpected task history request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	return s, searches, batches
}

func TestCollectPagesWithHistoryBatchLimit(t *testing.T) {
	rows := make([]object, 201)
	for i := range rows {
		rows[i] = row(number(int64(i+1)), "42", at(-3), nil, map[string][]change{ownerProperty: {ch("42", -3, "17")}})
	}
	s, searches, batches := taskHistoryFixture(t, rows)
	got, err := s.Collect(t.Context(), []byte(at(-1).Format(time.RFC3339)))
	if err != nil || len(got.Items) != len(rows) || string(got.Next) != epoch.Format(time.RFC3339) {
		t.Fatalf("collection: %v, %d items, cursor %q", err, len(got.Items), got.Next)
	}
	if searches.Load() != 2 || batches.Load() != 5 {
		t.Fatalf("got %d search pages and %d reads, want 2 pages and 5 history batches", searches.Load(), batches.Load())
	}
	seen := make(map[string]bool, len(rows))
	for _, item := range got.Items {
		seen[item.Fields["object_id"]] = true
	}
	for _, o := range rows {
		if !seen[o.ID] {
			t.Errorf("missing record %s", o.ID)
		}
	}
}

func TestCollectSkipsOnlyConflictingMillisecondForProperty(t *testing.T) {
	earlier := ch("2026-12-10T12:00:00Z", -5, "17")
	due := ch("2026-12-11T12:00:00Z", -2, "17")
	conflict := ch("2026-12-12T12:00:00Z", -2, "17")
	later := ch("2026-12-13T12:00:00Z", -1, "17")
	assigned := ch("42", -3, "17")
	completed := ch("COMPLETED", -2, "7")
	rows := []object{
		row("1", "42", at(-1), nil, map[string][]change{
			ownerProperty: {assigned}, taskDue: {later, earlier, conflict, due}, taskStatus: {completed, ch("NOT_STARTED", -3, "17")},
		}),
		row("2", "42", at(-1), nil, map[string][]change{ownerProperty: {assigned, assigned}}),
	}
	rows[0].Created = at(-3)
	s, _, _ := taskHistoryFixture(t, rows)
	got, err := s.Collect(t.Context(), []byte(at(-4).Format(time.RFC3339)))
	if err != nil || string(got.Next) != epoch.Format(time.RFC3339) {
		t.Fatalf("history conflict stopped the pass: %v, cursor %q", err, got.Next)
	}
	var keys []string
	for _, it := range got.Items {
		keys = append(keys, it.Key)
	}
	want := []string{
		"hubspot:12:task:1:due_changed:" + number(earlier.At.UnixMilli()),
		"hubspot:12:task:1:assigned:" + number(assigned.At.UnixMilli()),
		"hubspot:12:task:1:created:" + number(assigned.At.UnixMilli()),
		"hubspot:12:task:2:assigned:" + number(assigned.At.UnixMilli()),
		"hubspot:12:task:1:completed:" + number(completed.At.UnixMilli()),
		"hubspot:12:task:1:due_changed:" + number(later.At.UnixMilli()),
	}
	if !slices.Equal(keys, want) {
		t.Fatalf("event keys = %v, want %v", keys, want)
	}
}

func TestCollectSkipsUnparseableDueDateHistoryValue(t *testing.T) {
	set := ch("2026-12-11T12:00:00Z", -5, "17")
	clear := ch("", -1, "17")
	task := row("1", "42", at(-1), nil, map[string][]change{
		ownerProperty: {ch("42", -30, "17")},
		taskDue:       {clear, ch("not-a-date", -3, "17"), set},
		taskStatus:    {ch("COMPLETED", -2, "7"), ch("NOT_STARTED", -30, "17")},
	})
	s, _, _ := taskHistoryFixture(t, []object{task})
	got, err := s.Collect(t.Context(), []byte(at(-4).Format(time.RFC3339)))
	if err != nil || len(got.Items) != 3 || string(got.Next) != epoch.Format(time.RFC3339) {
		t.Fatalf("collection: %v, %d items, cursor %q", err, len(got.Items), got.Next)
	}
	if got.Items[0].Type != "due_changed" || !got.Items[0].OccurredAt.Equal(set.At) ||
		got.Items[1].Type != "completed" || got.Items[2].Type != "due_changed" || !got.Items[2].OccurredAt.Equal(clear.At) ||
		got.Items[2].EventTitle != "Due date cleared" {
		t.Fatalf("want the valid due-date and completion events, got %+v", got.Items)
	}
}

func TestCollectIgnoresHistoryConflictsOlderThanBaseline(t *testing.T) {
	deal := row("1", "42", at(-1), map[string]string{"pipeline": "p", "dealstage": "b"}, map[string][]change{
		ownerProperty: {ch("42", -3, "17"), ch("77", -30, "17"), ch("42", -90, "7"), ch("77", -90, "17")},
		"dealstage":   {ch("b", -2, "17"), ch("a", -30, "17"), ch("c", -90, "7"), ch("d", -90, "17")},
	})
	s, _, _ := fixture(t, []string{"deals"}, func(w http.ResponseWriter, r *http.Request) {
		if bind(w, r) {
			return
		}
		switch r.URL.Path {
		case objects + "deals/search":
			// It can appear in either search; the collector should batch it once and request detailed history.
			writeJSON(w, searchReply{Total: 1, Results: []object{row(deal.ID, "42", deal.Updated, nil, nil)}})
		case objects + "deals/batch/read":
			writeJSON(w, map[string]any{"status": "COMPLETE", "results": []object{deal}})
		default:
			t.Errorf("unexpected deal history request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	got, err := s.Collect(t.Context(), []byte(at(-4).Format(time.RFC3339)))
	if err != nil || string(got.Next) != epoch.Format(time.RFC3339) || len(got.Items) != 2 {
		t.Fatalf("old conflict affected collection: %v, %d items, cursor %q", err, len(got.Items), got.Next)
	}
	if assigned, stage := got.Items[0], got.Items[1]; assigned.Type != "assigned" || !assigned.OccurredAt.Equal(at(-3)) ||
		stage.Type != "stage_changed" || !stage.OccurredAt.Equal(at(-2)) || stage.Fields["from_stage"] != "New" || stage.Fields["to_stage"] != "Qualified" {
		t.Fatalf("want an assignment and a stage change from the last pre-window value, got %+v", got.Items)
	}
}

func TestChronologicalKeepsTiedPreviousValues(t *testing.T) {
	steps, err := chronological([]change{
		ch("e", -40, "17"), ch("f", -40, "17"), // older than the baseline: ignored
		ch("a", -20, "17"), ch("b", -20, "17"), // both values provide the baseline
		ch("c", -4, "17"), ch("d", -4, "17"), // neither value is known to be last
		ch("a", -1, "17"), // subsequent unambiguous change
	}, at(-15))
	if err != nil || len(steps) != 3 {
		t.Fatalf("chronological: %v, %d steps", err, len(steps))
	}
	for i, want := range [][2]string{{"a", "b"}, {"c", "d"}} {
		got := steps[i]
		if !got.silent || len(got.tiedValues) != 2 || !got.couldBeValue(want[0]) || !got.couldBeValue(want[1]) || got.isValue(want[0]) || got.isValue(want[1]) {
			t.Errorf("step %d: want possible values %v without an event, got %+v", i, want, got)
		}
	}
	if steps[2].silent || !steps[2].isValue("a") {
		t.Fatalf("later unambiguous change was lost: %+v", steps[2])
	}
}

func TestCollectUnassignmentAfterTiedOwners(t *testing.T) {
	for _, tc := range []struct {
		name string
		min  int
	}{{"before window", -20}, {"inside window", -5}} {
		t.Run(tc.name, func(t *testing.T) {
			away := ch("77", -1, "17") // also one of the possible owners at the tied millisecond
			var batches atomic.Int32
			s, _, _ := fixture(t, []string{"contacts"}, func(w http.ResponseWriter, r *http.Request) {
				if bind(w, r) {
					return
				}
				switch r.URL.Path {
				case objects + "contacts/search":
					writeJSON(w, searchReply{Total: 2, Results: []object{row("1", "77", away.At, nil, nil), row("2", "77", away.At, nil, nil)}})
				case objects + "contacts/batch/read":
					history := []change{away, ch("42", tc.min, "7"), ch("77", tc.min, "17")}
					if batches.Add(1)%2 == 0 {
						history[1], history[2] = history[2], history[1] // tie order must not affect the result
					}
					rows := []object{
						row("1", "77", away.At, nil, map[string][]change{ownerProperty: history}),
						row("2", "77", away.At, nil, map[string][]change{ownerProperty: {away, ch("88", tc.min, "7"), ch("77", tc.min, "17")}}),
					}
					writeJSON(w, map[string]any{"status": "COMPLETE", "results": rows})
				default:
					t.Errorf("unexpected contact history request: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			})
			wantKey := "hubspot:12:contact:1:unassigned:" + number(away.At.UnixMilli())
			for range 2 {
				got, err := s.Collect(t.Context(), []byte(at(-4).Format(time.RFC3339)))
				if err != nil || len(got.Items) != 1 || string(got.Next) != epoch.Format(time.RFC3339) {
					t.Fatalf("collection: %v, %d items, cursor %q", err, len(got.Items), got.Next)
				}
				it := got.Items[0]
				if it.Type != "unassigned" || it.Key != wantKey || !it.OccurredAt.Equal(away.At) || it.Actor != "hubspot:user:17" || it.Own {
					t.Fatalf("want unassignment keyed and attributed by the later change, got %+v", it)
				}
			}
		})
	}
}

func TestCollectOmitsActorWhenTiedUpdatersDisagree(t *testing.T) {
	assigned := ch("42", -3, "7")
	task := row("1", "42", at(-1), nil, map[string][]change{
		ownerProperty: {assigned, ch("77", -30, "17"), ch("42", -3, "17")},
	})
	s, _, _ := taskHistoryFixture(t, []object{task})
	got, err := s.Collect(t.Context(), []byte(at(-4).Format(time.RFC3339)))
	if err != nil || len(got.Items) != 1 || string(got.Next) != epoch.Format(time.RFC3339) {
		t.Fatalf("collection: %v, %d items, cursor %q", err, len(got.Items), got.Next)
	}
	it := got.Items[0]
	if it.Type != "assigned" || it.Version != number(assigned.At.UnixMilli()) || it.Actor != "" || it.Own || !it.Addressed {
		t.Fatalf("want an addressed assignment with no actor, got %+v", it)
	}
}

func TestFirstRunUsesOnlyLatestOwnerMarkerAndSkipsMissingHistory(t *testing.T) {
	open := func(id string, history []change) object {
		return row(id, "42", at(-1), map[string]string{taskStatus: "NOT_STARTED"}, map[string][]change{ownerProperty: history})
	}
	latest := ch("42", -20, "7")
	rows := []object{
		open("1", nil),
		open("2", []change{ch("77", -90, "17"), latest, ch("42", -90, "7")}),
		open("3", []change{latest, ch("42", -20, "17")}),
		open("4", []change{latest, ch("77", -20, "17")}),
	}
	delete(rows[0].History, ownerProperty)
	s, _, _ := taskHistoryFixture(t, rows)
	got, err := s.Collect(t.Context(), nil)
	if err != nil || string(got.Next) != epoch.Format(time.RFC3339) || len(got.Items) != 2 {
		t.Fatalf("first run: %v, %d items, cursor %q", err, len(got.Items), got.Next)
	}
	wantVersion := number(latest.At.UnixMilli())
	for _, it := range got.Items {
		if it.Type != "assigned" || it.Version != wantVersion {
			t.Errorf("want assignment keyed by latest marker, got %+v", it)
		}
	}
	if known, unknown := got.Items[0], got.Items[1]; known.Subject != "hubspot:12:task:2" || !known.Own || known.Actor != "hubspot:user:7" ||
		unknown.Subject != "hubspot:12:task:3" || unknown.Own || unknown.Actor != "" {
		t.Fatalf("want only trustworthy owner markers and actors, got %+v", got.Items)
	}
}
