package attention

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/keychain"
)

const (
	fixtureOrigin = "https://signal.fixture.test:9443"
	fixtureReader = "act_01m6a6ft00e40r2081040g2081"
	fixtureHuman  = "act_01m6a6ft00e40r2081040g2082"
	otherHuman    = "act_01m6a6ft00e40r2081040g2083"
	fixtureTriage = "evt_01m6a6ft00e40r2081040g2084"
	fixtureAsk    = "evt_01m6a6ft00e40r2081040g2085"
	secondAsk     = "evt_01m6a6ft00e40r2081040g2086"
	activity      = "2025-01-06T09:00:00.000Z"
	triaged       = "2025-01-06T10:00:00.000Z"
	asked         = "2025-01-05T15:04:00.000Z"
	private       = "UNTRUSTED FIXTURE CONTENT"
	// Dummy bytes in Signal's key format, never issued by a service.
	fixtureKey = "sig_01m6a6ft00e40r2081040g2087_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

type doc = map[string]any

type exchange struct {
	path   string
	post   string
	answer doc
	raw    string
	status int
	add    http.Header
	err    error
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fixtureBinding() Binding {
	return Binding{Origin: fixtureOrigin, ReaderID: fixtureReader, HumanID: fixtureHuman, Threads: []WorkThread{
		{ID: "thr_01m6a6ft00e40r2081040g2088", Number: 42, Subject: "github:pr:fixture/work#9", Label: "Selected review"},
	}}
}

func threadDoc(p WorkThread) doc {
	own := "signal:thread:" + strconv.FormatInt(p.Number, 10)
	return doc{
		"id": p.ID, "number": p.Number, "subject": own,
		"subjects": []string{own, p.Subject}, "subject_count": 2, "last_activity_at": activity,
		"archived_at": nil, "merged_into": nil, "title": private, "description": private,
		"url": "https://untrusted.test/" + fixtureKey,
	}
}

func searchHit(p WorkThread, id string) doc {
	return doc{"thread": threadDoc(p), "event": doc{
		"id": id, "occurred_at": asked, "title": private, "body_preview": private, "key": fixtureKey, "type": private,
	}}
}

func script(b Binding) []exchange {
	p := b.Threads[0]
	me := doc{"actor": doc{"id": fixtureReader, "type": "agent", "works_for": fixtureHuman, "approval_app": false},
		"curator": false, "scopes": []string{"read"}}
	human := doc{"id": fixtureHuman, "type": "human", "deactivated_at": nil, "name": private}
	steps := []exchange{{path: "/api/me", answer: me}, {path: "/api/actors/" + fixtureHuman, answer: human}}
	q := url.Values{"person": {fixtureHuman}, "ball": {"me"}, "status": {"open"}, "text": {"false"}, "limit": {"100"}}
	var numbers []string
	for _, p := range b.Threads {
		q.Add("subject", p.Subject)
		numbers = append(numbers, strconv.Quote(strconv.FormatInt(p.Number, 10)))
		params := url.Values{"subject": {p.Subject}, "text": {"false"}}
		steps = append(steps, exchange{path: "/api/threads?" + params.Encode(), answer: threadDoc(p)})
	}
	queuedThread := threadDoc(p)
	queuedThread["subjects"], queuedThread["subject_count"] = []string{p.Subject}, 1 // Queue lists outside subjects only.
	queue := doc{"person": doc{"id": fixtureHuman, "type": "human", "name": private}, "total": 1, "next_cursor": nil, "data": []doc{{
		"thread": queuedThread, "triage": doc{"event_id": fixtureTriage, "status": "awaiting_user", "ball": "me",
			"set_at": triaged, "checked_at": activity, "draft": private, "next_action": private, "summary": fixtureKey},
		"children": []doc{}, "children_count": 0,
		"asks":   []doc{{"event_id": fixtureAsk, "thread_id": p.ID, "to": human, "closed_at": nil, "closed_by": nil}},
		"states": []doc{{"metadata": doc{"ignore": 0.5, "text": private}}},
	}}}
	search := doc{"data": []doc{searchHit(p, fixtureAsk)}, "total": 1, "total_capped": false, "warnings": []doc{}, "next_cursor": nil}
	steps = append(steps, exchange{path: "/api/queue?" + q.Encode(), answer: queue}, exchange{
		path: "/api/search", answer: search,
		post: `{"group":"event","text":false,"count":true,"limit":100,"query":{"operator":"and","children":[` +
			`{"field":"thread.number","operator":"in","value":[` + strings.Join(numbers, ",") + `]},` +
			`{"field":"ask.open","operator":"eq","value":true},` +
			`{"field":"ask.to","operator":"eq","value":"` + fixtureHuman + `"}]}}`,
	})
	for _, p := range b.Threads {
		params := url.Values{"subject": {p.Subject}, "text": {"false"}}
		steps = append(steps, exchange{path: "/api/threads?" + params.Encode(), answer: threadDoc(p)})
	}
	return steps
}

func withFixture(t *testing.T, b Binding, steps []exchange) (*Client, keychain.Secret) {
	t.Helper()
	n := 0
	t.Cleanup(func() {
		if n != len(steps) {
			t.Errorf("made %d of %d expected fixture requests", n, len(steps))
		}
	})
	c, err := newClient(b, transportFunc(func(r *http.Request) (*http.Response, error) {
		t.Helper()
		if n >= len(steps) {
			t.Fatal("unexpected extra request")
		}
		s := steps[n]
		n++
		if r.URL.Scheme+"://"+r.URL.Host != fixtureOrigin || r.URL.User != nil || r.URL.RequestURI() != s.path ||
			r.Header.Get("Authorization") != "Bearer "+fixtureKey || r.Header.Get("Accept") != "application/json" ||
			!strings.Contains(r.Header.Get("Cache-Control"), "no-cache") {
			t.Fatalf("request %d did not match its pinned destination, selectors or headers", n)
		}
		if s.post == "" {
			if r.Method != http.MethodGet || r.Body != nil {
				t.Fatal("read must be a GET with no body")
			}
		} else {
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.Body == nil {
				t.Fatal("search must be a JSON POST")
			}
			sent, err := io.ReadAll(r.Body)
			r.Body.Close()
			var got, want any
			if err != nil || json.Unmarshal(sent, &got) != nil || json.Unmarshal([]byte(s.post), &want) != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("search did not use the exact pinned AST and envelope options")
			}
		}
		if s.err != nil {
			return nil, s.err
		}
		body := s.raw
		if body == "" {
			encoded, err := json.Marshal(s.answer)
			if err != nil {
				t.Fatal("invalid response fixture")
			}
			body = string(encoded)
		}
		headers := http.Header{"Content-Type": {"application/json; charset=utf-8"}}
		for k, v := range s.add {
			headers[k] = v
		}
		if s.status == 0 {
			s.status = http.StatusOK
		}
		return &http.Response{StatusCode: s.status, Header: headers, Body: io.NopCloser(strings.NewReader(body))}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	key, err := keychain.FromString(fixtureKey)
	if err != nil {
		t.Fatal("bad fixture key")
	}
	return c, key
}

func TestReadProjectsAndDeduplicatesEvidence(t *testing.T) {
	b := fixtureBinding()
	b.Threads = append(b.Threads, WorkThread{ID: "thr_01m6a6ft00e40r2081040g2089", Number: (1 << 53) - 1, Subject: "jira:FIX-1", Label: "Selected issue"})
	steps := script(b)
	first, second := b.Threads[0], b.Threads[1]
	steps[5].answer["data"] = []doc{searchHit(second, secondAsk), searchHit(first, fixtureAsk), searchHit(first, fixtureAsk)}
	steps[5].answer["total"] = 2
	c, key := withFixture(t, b, steps)
	b.Threads[0].Label, b.Threads[0].Subject = private, "jira:UNBOUND" // New froze the pins.
	got, err := c.Read(t.Context(), key)
	if err != nil || !got.Complete || got.ReadAt.IsZero() {
		t.Fatalf("expected a complete read: %v", err)
	}
	at := func(s string) time.Time { v, _ := time.Parse(time.RFC3339Nano, s); return v }
	want := []Item{
		{Label: first.Label, ThreadID: first.ID, Number: first.Number, Evidence: []Evidence{
			{Kind: QueueEvidence, EventID: fixtureTriage, At: at(triaged)}, {Kind: AskEvidence, EventID: fixtureAsk, At: at(asked)},
		}},
		{Label: second.Label, ThreadID: second.ID, Number: second.Number, Evidence: []Evidence{
			{Kind: AskEvidence, EventID: secondAsk, At: at(asked)},
		}},
	}
	if !reflect.DeepEqual(got.Items, want) {
		t.Fatal("did not return exactly the trusted labels, references and timestamps")
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), private) || strings.Contains(string(raw), fixtureKey) || strings.Contains(string(raw), "https:") {
		t.Fatal("projection included untrusted fixture data")
	}
}

func TestEmptyReadIsCompleteOnlyWhileBindingStillHolds(t *testing.T) {
	b := fixtureBinding()
	steps := script(b)
	for _, i := range []int{3, 4} {
		steps[i].answer["data"], steps[i].answer["total"] = []doc{}, 0
	}
	steps = append(steps, exchange{path: "/api/me", status: 401, raw: private + fixtureKey})
	c, key := withFixture(t, b, steps)
	got, err := c.Read(t.Context(), key)
	if err != nil || !got.Complete || len(got.Items) != 0 {
		t.Fatalf("expected an explicitly complete empty selection: %v", err)
	}
	got, err = c.Read(t.Context(), key)
	assertFailure(t, got, err, ErrUnavailable)
}

func TestInvalidLocalBindingOrKeyMakesNoRequests(t *testing.T) {
	for _, origin := range []string{"http://127.0.0.1", fixtureOrigin + "/api", fixtureOrigin + "?", fixtureOrigin + "#", "https://user@signal.fixture.test"} {
		b := fixtureBinding()
		b.Origin = origin
		if _, err := New(b); !errors.Is(err, ErrBinding) {
			t.Fatal("accepted an origin other than bare HTTPS")
		}
	}
	for _, edit := range []func(*Binding){
		func(b *Binding) { b.ReaderID = b.HumanID },
		func(b *Binding) { b.HumanID = "me" },
		func(b *Binding) { b.Threads = nil },
		func(b *Binding) { b.Threads = append(b.Threads, b.Threads[0]) },
		func(b *Binding) { b.Threads[0].ID = "#42" },
		func(b *Binding) { b.Threads[0].Number = 1 << 53 },
		func(b *Binding) { b.Threads[0].Subject = "signal:thread:42" },
		func(b *Binding) { b.Threads[0].Label = "" },
	} {
		b := fixtureBinding()
		edit(&b)
		if _, err := New(b); !errors.Is(err, ErrBinding) {
			t.Fatal("accepted an unpinned identity or thread")
		}
	}
	host, err := Egress(fixtureOrigin)
	if err != nil || host.Address != "signal.fixture.test:9443" {
		t.Fatal("wrong egress declaration")
	}
	c, _ := withFixture(t, fixtureBinding(), nil)
	got, err := c.Read(context.Background(), keychain.Secret{})
	assertFailure(t, got, err, ErrCredential)
}

func assertFailure(t *testing.T, got Snapshot, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || !reflect.DeepEqual(got, Snapshot{}) {
		t.Errorf("wanted %v and no evidence, got error %v (complete: %v, items: %d)", want, err, got.Complete, len(got.Items))
	}
	if err != nil && (strings.Contains(err.Error(), private) || strings.Contains(err.Error(), fixtureKey) || strings.Contains(err.Error(), "https:")) {
		t.Fatal("error exposed response, transport or credential data")
	}
}

func TestUnexpectedReaderOrHumanFailsBeforeWork(t *testing.T) {
	for _, tc := range []struct {
		name string
		step int
		edit func(doc)
	}{
		{"other reader", 0, func(d doc) { d["actor"].(doc)["id"] = otherHuman }},
		{"other owner", 0, func(d doc) { d["actor"].(doc)["works_for"] = otherHuman }},
		{"integration", 0, func(d doc) { d["actor"].(doc)["type"] = "integration" }},
		{"approval app", 0, func(d doc) { d["actor"].(doc)["approval_app"] = true }},
		{"missing app role", 0, func(d doc) { delete(d["actor"].(doc), "approval_app") }},
		{"curator", 0, func(d doc) { d["curator"] = true }},
		{"write key", 0, func(d doc) { d["scopes"] = []string{"read", "write"} }},
		{"relay key", 0, func(d doc) { d["scopes"] = []string{"read", "relay"} }},
		{"wrong person", 1, func(d doc) { d["id"] = otherHuman }},
		{"inactive human", 1, func(d doc) { d["deactivated_at"] = triaged }},
		{"unknown activity", 1, func(d doc) { delete(d, "deactivated_at") }},
		{"not human", 1, func(d doc) { d["type"] = "agent" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixtureBinding()
			steps := script(b)[:tc.step+1]
			tc.edit(steps[tc.step].answer)
			c, key := withFixture(t, b, steps)
			got, err := c.Read(t.Context(), key)
			assertFailure(t, got, err, ErrBinding)
		})
	}
}

func rowOf(s *exchange) doc { return s.answer["data"].([]doc)[0] }

func TestWorkReadRefusesIncompleteOrUntrustedEvidence(t *testing.T) {
	for _, tc := range []struct {
		name string
		step int
		want error
		edit func(*exchange)
	}{
		{"subject not found", 2, ErrUnavailable, func(s *exchange) { s.status = 404 }},
		{"moved subject", 2, ErrBinding, func(s *exchange) { s.answer["id"] = "thr_01m6a6ft00e40r2081040g2089" }},
		{"wrong canonical subject", 2, ErrBinding, func(s *exchange) { s.answer["subject"] = "signal:thread:7" }},
		{"no matching subject", 2, ErrBinding, func(s *exchange) { s.answer["subjects"] = []string{"signal:thread:42", "jira:OTHER-1"} }},
		{"truncated subjects", 2, ErrIncomplete, func(s *exchange) { s.answer["subject_count"] = 101 }},
		{"merged thread", 2, ErrBinding, func(s *exchange) { s.answer["merged_into"] = "thr_01m6a6ft00e40r2081040g2089" }},
		{"archived thread", 2, ErrStale, func(s *exchange) { s.answer["archived_at"] = triaged }},
		{"wrong queue owner", 3, ErrBinding, func(s *exchange) { s.answer["person"].(doc)["id"] = otherHuman }},
		{"missing queue owner", 3, ErrBinding, func(s *exchange) { delete(s.answer, "person") }},
		{"queued ask to another human", 3, ErrBinding, func(s *exchange) { rowOf(s)["asks"].([]doc)[0]["to"] = doc{"id": otherHuman, "type": "human"} }},
		{"queued ask on another thread", 3, ErrBinding, func(s *exchange) { rowOf(s)["asks"].([]doc)[0]["thread_id"] = "thr_01m6a6ft00e40r2081040g2089" }},
		{"closed ask", 3, ErrStale, func(s *exchange) { rowOf(s)["asks"].([]doc)[0]["closed_at"] = triaged }},
		{"queue cursor", 3, ErrIncomplete, func(s *exchange) { s.answer["next_cursor"] = private }},
		{"queue count gap", 3, ErrIncomplete, func(s *exchange) { s.answer["total"] = 2 }},
		{"queue folded rows", 3, ErrIncomplete, func(s *exchange) { rowOf(s)["children_count"] = 1 }},
		{"queue done", 3, ErrStale, func(s *exchange) { rowOf(s)["triage"].(doc)["status"] = "handled" }},
		{"ball is theirs", 3, ErrStale, func(s *exchange) { rowOf(s)["triage"].(doc)["ball"] = "them" }},
		{"queue still snoozed", 3, ErrStale, func(s *exchange) {
			t := rowOf(s)["triage"].(doc)
			t["status"], t["snooze_until"] = "snoozed", "9999-01-01T00:00:00Z"
		}},
		{"stale triage", 3, ErrStale, func(s *exchange) { rowOf(s)["triage"].(doc)["checked_at"] = asked }},
		{"cached reply", 3, ErrStale, func(s *exchange) { s.add = http.Header{"Age": {"1"}} }},
		{"newer activity", 4, ErrStale, func(s *exchange) { rowOf(s)["thread"].(doc)["last_activity_at"] = triaged }},
		{"wrong thread number", 4, ErrBinding, func(s *exchange) { rowOf(s)["thread"].(doc)["number"] = 43 }},
		{"bad event timestamp", 4, ErrMalformed, func(s *exchange) { rowOf(s)["event"].(doc)["occurred_at"] = private }},
		{"missing search cursor", 4, ErrMalformed, func(s *exchange) { delete(s.answer, "next_cursor") }},
		{"null search data", 4, ErrMalformed, func(s *exchange) { s.answer["data"] = nil }},
		{"search cursor", 4, ErrIncomplete, func(s *exchange) { s.answer["next_cursor"] = private }},
		{"search count gap", 4, ErrIncomplete, func(s *exchange) { s.answer["total"] = 2 }},
		{"search total capped", 4, ErrIncomplete, func(s *exchange) { s.answer["total_capped"] = true }},
		{"search warning", 4, ErrIncomplete, func(s *exchange) { s.answer["warnings"] = []doc{{"message": private}} }},
		{"search missed queued ask", 4, ErrStale, func(s *exchange) { s.answer["data"], s.answer["total"] = []doc{}, 0 }},
		{"search gained queued ask", 4, ErrStale, func(s *exchange) { rowOf(s)["event"].(doc)["id"] = secondAsk }},
		{"conflicting duplicate", 4, ErrStale, func(s *exchange) {
			hit := searchHit(fixtureBinding().Threads[0], fixtureAsk)
			hit["event"].(doc)["occurred_at"] = triaged
			s.answer["data"] = []doc{rowOf(s), hit}
		}},
		{"duplicate JSON field", 4, ErrMalformed, func(s *exchange) { s.raw = `{"data":null,"data":[],"total":0,"next_cursor":null}` }},
		{"oversize reply", 4, ErrIncomplete, func(s *exchange) { s.raw = strings.Repeat(" ", maxResponse+1) }},
		{"changed during read", 5, ErrStale, func(s *exchange) { s.answer["last_activity_at"] = triaged }},
		{"vanished during read", 5, ErrUnavailable, func(s *exchange) { s.status = 404 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixtureBinding()
			steps := script(b)[:tc.step+1]
			tc.edit(&steps[tc.step])
			c, key := withFixture(t, b, steps)
			got, err := c.Read(t.Context(), key)
			assertFailure(t, got, err, tc.want)
		})
	}
}

func TestExpiredSnoozeIsOpen(t *testing.T) {
	b := fixtureBinding()
	steps := script(b)
	row := rowOf(&steps[3])
	triage := row["triage"].(doc)
	triage["status"], triage["snooze_until"], triage["checked_at"] = "snoozed", "2025-01-06T11:00:00.000Z", nil
	row["asks"] = []doc{}
	steps[4].answer["data"], steps[4].answer["total"] = []doc{}, 0
	c, key := withFixture(t, b, steps)
	got, err := c.Read(t.Context(), key)
	if err != nil || !got.Complete || len(got.Items) != 1 || len(got.Items[0].Evidence) != 1 || got.Items[0].Evidence[0].Kind != QueueEvidence {
		t.Fatalf("ended snooze was not open queue evidence: %v", err)
	}
}

func TestRedirectsAndTransportErrorsStayPrivate(t *testing.T) {
	for name, failure := range map[string]exchange{
		"same host redirect":  {status: 307, add: http.Header{"Location": {"/api/events?key=" + fixtureKey}}, raw: private},
		"other host redirect": {status: 302, add: http.Header{"Location": {"https://untrusted.test/" + fixtureKey}}, raw: private},
		"malformed redirect":  {status: 302, add: http.Header{"Location": {"https://untrusted.test/%xx" + fixtureKey}}, raw: private},
		"transport error":     {err: errors.New("https://untrusted.test/" + fixtureKey)},
		"refusal":             {status: 429, raw: private + fixtureKey},
	} {
		t.Run(name, func(t *testing.T) {
			b := fixtureBinding()
			steps := script(b)[:5]
			failure.path, failure.post = steps[4].path, steps[4].post
			steps[4] = failure
			c, key := withFixture(t, b, steps)
			got, err := c.Read(t.Context(), key)
			assertFailure(t, got, err, ErrUnavailable)
		})
	}
}
