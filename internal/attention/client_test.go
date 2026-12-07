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

	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/keychain"
)

const (
	fixtureOrigin    = "https://signal.fixture.test:9443"
	fixtureReader    = "act_01m6a6ft00e40r2081040g2081"
	fixtureHuman     = "act_01m6a6ft00e40r2081040g2082"
	fixtureHandle    = "fixture"
	fixtureCollector = "act_01m6a6ft00e40r2081040g208a"
	identityReads    = 3 // /api/me, the pinned human, and the pinned collector
	otherHuman       = "act_01m6a6ft00e40r2081040g2083"
	fixtureTriage    = "evt_01m6a6ft00e40r2081040g2084"
	fixtureAsk       = "evt_01m6a6ft00e40r2081040g2085"
	secondAsk        = "evt_01m6a6ft00e40r2081040g2086"
	activity         = "2025-01-06T09:00:00.000Z"
	triaged          = "2025-01-06T10:00:00.000Z"
	asked            = "2025-01-05T15:04:00.000Z"
	private          = "UNTRUSTED FIXTURE CONTENT"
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
	return Binding{Origin: fixtureOrigin, ReaderID: fixtureReader, HumanID: fixtureHuman, HumanHandle: fixtureHandle,
		Sources:     map[string]CoverageRequirement{fixtureCode: NoChannelReach, fixtureJira: NoChannelReach},
		CollectorID: fixtureCollector, Threads: []WorkThread{{
			ID: "thr_01m6a6ft00e40r2081040g2088", Number: 42, Subject: "github:pr:fixture/work#9", Label: "Selected review", Source: fixtureCode,
		},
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

func identityScript() []exchange {
	me := doc{"actor": doc{"id": fixtureReader, "type": "agent", "works_for": fixtureHuman, "approval_app": false},
		"curator": false, "scopes": []string{"read"}}
	human := doc{"id": fixtureHuman, "type": "human", "handle": fixtureHandle, "deactivated_at": nil, "name": private}
	collector := doc{"id": fixtureCollector, "type": "integration", "works_for": fixtureHuman, "deactivated_at": nil, "approval_app": false}
	return []exchange{{path: "/api/me", answer: me}, {path: "/api/actors/" + fixtureHuman, answer: human},
		{path: "/api/actors/" + fixtureCollector, answer: collector}}
}

func script(b Binding) []exchange {
	p := b.Threads[0]
	steps := identityScript()
	human := steps[1].answer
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
	return append(steps, identityScript()...)
}

func withFixture(t *testing.T, b Binding, steps []exchange) (*Client, keychain.Secret) {
	t.Helper()
	n := 0
	t.Cleanup(func() {
		if n != len(steps) {
			t.Errorf("made %d of %d expected fixture requests", n, len(steps))
		}
	})
	return fixtureClient(t, b, func(_ *http.Request) exchange {
		if n >= len(steps) {
			t.Fatal("unexpected extra request")
		}
		s := steps[n]
		n++
		return s
	})
}

func fixtureClient(t *testing.T, b Binding, next func(*http.Request) exchange) (*Client, keychain.Secret) {
	t.Helper()
	n := 0
	transport := transportFunc(func(r *http.Request) (*http.Response, error) {
		t.Helper()
		s := next(r)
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
	})
	c, err := newClient(b, egresstest.SignalTransport(t, egresstest.Bearer("reader", fixtureKey), transport, "what_needs_me"))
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
	b.Threads = append(b.Threads, jiraThread())
	steps := script(b)
	first, second := b.Threads[0], b.Threads[1]
	search := steps[identityReads+len(b.Threads)+1].answer
	search["data"] = []doc{searchHit(second, secondAsk), searchHit(first, fixtureAsk), searchHit(first, fixtureAsk)}
	search["total"] = 2
	reports := append(healthyCoverage(fixtureCode, coverageEvent), healthyCoverage(fixtureJira, secondCoverageEvent)...)
	c, key := withFixture(t, b, withCoverage(steps, reports...))
	// New froze both the work and coverage pins.
	b.Threads[0].Label, b.Threads[0].Subject, b.Threads[0].Source = private, "jira:UNBOUND", "other"
	b.Sources[fixtureCode] = RequireChannelReach
	got, err := c.Read(t.Context(), key)
	wantCoverage := []SourceCoverage{{Source: fixtureCode, Status: CoverageLastObservedOK}, {Source: fixtureJira, Status: CoverageLastObservedOK}}
	if err != nil || got.Complete || !got.SignalComplete || got.ReadAt.IsZero() || !reflect.DeepEqual(got.Coverage, wantCoverage) {
		t.Fatalf("expected a verified work read with only last-observed coverage: coverage=%v err=%v", got.Coverage, err)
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
	assertPrivateProjection(t, got)
}

func TestQuietReadStaysPartialAndRechecksReaderOnNextCall(t *testing.T) {
	b := fixtureBinding()
	steps := withCoverage(quietScript(b), healthyCoverage(fixtureCode, coverageEvent)...)
	steps = append(steps, exchange{path: "/api/me", status: 401, raw: private + fixtureKey})
	c, key := withFixture(t, b, steps)
	got, err := c.Read(t.Context(), key)
	want := []SourceCoverage{{Source: fixtureCode, Status: CoverageLastObservedOK}}
	if err != nil || got.Complete || !got.SignalComplete || len(got.Items) != 0 || !reflect.DeepEqual(got.Coverage, want) {
		t.Fatalf("expected an explicitly partial empty selection: %v", err)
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
		func(b *Binding) { b.HumanHandle = "@fixture" },
		func(b *Binding) { b.HumanHandle = "" },
		func(b *Binding) { b.CollectorID = b.ReaderID },
		func(b *Binding) { b.CollectorID = b.HumanID },
		func(b *Binding) { b.CollectorID = "" },
		func(b *Binding) { b.Threads = nil },
		func(b *Binding) { b.Threads = append(b.Threads, b.Threads[0]) },
		func(b *Binding) { b.Threads[0].ID = "#42" },
		func(b *Binding) { b.Threads[0].Number = 1 << 53 },
		func(b *Binding) { b.Threads[0].Subject = "signal:thread:42" },
		func(b *Binding) { b.Threads[0].Label = "" },
		func(b *Binding) { b.Threads[0].Source, b.Sources[""] = "", NoChannelReach },
		func(b *Binding) { b.Threads[0].Source, b.Sources["other:issues"] = "other:issues", NoChannelReach },
		func(b *Binding) { delete(b.Sources, fixtureCode) },
		func(b *Binding) { b.Sources[fixtureCode] = CoverageRequirement(255) },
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

func TestUnverifiedIdentityFailsBeforeWork(t *testing.T) {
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
		{"wrong handle", 1, func(d doc) { d["handle"] = "other" }},
		{"missing handle", 1, func(d doc) { delete(d, "handle") }},
		{"inactive human", 1, func(d doc) { d["deactivated_at"] = triaged }},
		{"unknown activity", 1, func(d doc) { delete(d, "deactivated_at") }},
		{"not human", 1, func(d doc) { d["type"] = "agent" }},
		{"wrong collector id", 2, func(d doc) { d["id"] = fixtureReader }},
		{"wrong collector type", 2, func(d doc) { d["type"] = "agent" }},
		{"reassigned collector", 2, func(d doc) { d["works_for"] = otherHuman }},
		{"unassigned collector", 2, func(d doc) { d["works_for"] = nil }},
		{"inactive collector", 2, func(d doc) { d["deactivated_at"] = triaged }},
		{"missing collector activity", 2, func(d doc) { delete(d, "deactivated_at") }},
		{"collector is approval app", 2, func(d doc) { d["approval_app"] = true }},
		{"missing collector role", 2, func(d doc) { delete(d, "approval_app") }},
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

func TestIdentityMustStillMatchAfterWork(t *testing.T) {
	for _, tc := range []struct {
		name string
		step int
		want error
		edit func(*exchange)
	}{
		{"revoked reader", 0, ErrUnavailable, func(s *exchange) { s.status = 401 }},
		{"expanded grant", 0, ErrBinding, func(s *exchange) { s.answer["scopes"] = []string{"read", "write"} }},
		{"reassigned reader", 0, ErrBinding, func(s *exchange) { s.answer["actor"].(doc)["works_for"] = otherHuman }},
		{"changed human", 1, ErrBinding, func(s *exchange) { s.answer["handle"] = "other" }},
		{"inactive collector", 2, ErrBinding, func(s *exchange) { s.answer["deactivated_at"] = triaged }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixtureBinding()
			steps := script(b)
			last := len(steps) - identityReads + tc.step
			tc.edit(&steps[last])
			c, key := withFixture(t, b, withCoverage(steps[:last+1], healthyCoverage(fixtureCode, coverageEvent)...))
			got, err := c.Read(t.Context(), key)
			assertFailure(t, got, err, tc.want) // neither obtained work nor healthy coverage survives
		})
	}
}

func rowOf(s *exchange) doc { return s.answer["data"].([]doc)[0] }

func TestWorkReadRefusesIncompleteOrUntrustedEvidence(t *testing.T) {
	// The single-thread work sequence starts after all identity reads.
	const (
		resolve = identityReads + iota
		queue
		search
		recheck
	)
	for _, tc := range []struct {
		name string
		step int
		want error
		edit func(*exchange)
	}{
		{"subject not found", resolve, ErrUnavailable, func(s *exchange) { s.status = 404 }},
		{"moved subject", resolve, ErrBinding, func(s *exchange) { s.answer["id"] = "thr_01m6a6ft00e40r2081040g2089" }},
		{"wrong canonical subject", resolve, ErrBinding, func(s *exchange) { s.answer["subject"] = "signal:thread:7" }},
		{"no matching subject", resolve, ErrBinding, func(s *exchange) { s.answer["subjects"] = []string{"signal:thread:42", "jira:OTHER-1"} }},
		{"truncated subjects", resolve, ErrIncomplete, func(s *exchange) { s.answer["subject_count"] = 101 }},
		{"merged thread", resolve, ErrBinding, func(s *exchange) { s.answer["merged_into"] = "thr_01m6a6ft00e40r2081040g2089" }},
		{"archived thread", resolve, ErrStale, func(s *exchange) { s.answer["archived_at"] = triaged }},
		{"wrong queue owner", queue, ErrBinding, func(s *exchange) { s.answer["person"].(doc)["id"] = otherHuman }},
		{"missing queue owner", queue, ErrBinding, func(s *exchange) { delete(s.answer, "person") }},
		{"queued ask to another human", queue, ErrBinding, func(s *exchange) { rowOf(s)["asks"].([]doc)[0]["to"] = doc{"id": otherHuman, "type": "human"} }},
		{"queued ask on another thread", queue, ErrBinding, func(s *exchange) { rowOf(s)["asks"].([]doc)[0]["thread_id"] = "thr_01m6a6ft00e40r2081040g2089" }},
		{"closed ask", queue, ErrStale, func(s *exchange) { rowOf(s)["asks"].([]doc)[0]["closed_at"] = triaged }},
		{"queue cursor", queue, ErrIncomplete, func(s *exchange) { s.answer["next_cursor"] = private }},
		{"queue count gap", queue, ErrIncomplete, func(s *exchange) { s.answer["total"] = 2 }},
		{"queue folded rows", queue, ErrIncomplete, func(s *exchange) { rowOf(s)["children_count"] = 1 }},
		{"queue done", queue, ErrStale, func(s *exchange) { rowOf(s)["triage"].(doc)["status"] = "handled" }},
		{"ball is theirs", queue, ErrStale, func(s *exchange) { rowOf(s)["triage"].(doc)["ball"] = "them" }},
		{"queue still snoozed", queue, ErrStale, func(s *exchange) {
			t := rowOf(s)["triage"].(doc)
			t["status"], t["snooze_until"] = "snoozed", "9999-01-01T00:00:00Z"
		}},
		{"stale triage", queue, ErrStale, func(s *exchange) { rowOf(s)["triage"].(doc)["checked_at"] = asked }},
		{"cached reply", queue, ErrStale, func(s *exchange) { s.add = http.Header{"Age": {"1"}} }},
		{"newer activity", search, ErrStale, func(s *exchange) { rowOf(s)["thread"].(doc)["last_activity_at"] = triaged }},
		{"wrong thread number", search, ErrBinding, func(s *exchange) { rowOf(s)["thread"].(doc)["number"] = 43 }},
		{"bad event timestamp", search, ErrMalformed, func(s *exchange) { rowOf(s)["event"].(doc)["occurred_at"] = private }},
		{"missing search cursor", search, ErrMalformed, func(s *exchange) { delete(s.answer, "next_cursor") }},
		{"null search data", search, ErrMalformed, func(s *exchange) { s.answer["data"] = nil }},
		{"search cursor", search, ErrIncomplete, func(s *exchange) { s.answer["next_cursor"] = private }},
		{"search count gap", search, ErrIncomplete, func(s *exchange) { s.answer["total"] = 2 }},
		{"search total capped", search, ErrIncomplete, func(s *exchange) { s.answer["total_capped"] = true }},
		{"search warning", search, ErrIncomplete, func(s *exchange) { s.answer["warnings"] = []doc{{"message": private}} }},
		{"search missed queued ask", search, ErrStale, func(s *exchange) { s.answer["data"], s.answer["total"] = []doc{}, 0 }},
		{"search gained queued ask", search, ErrStale, func(s *exchange) { rowOf(s)["event"].(doc)["id"] = secondAsk }},
		{"conflicting duplicate", search, ErrStale, func(s *exchange) {
			hit := searchHit(fixtureBinding().Threads[0], fixtureAsk)
			hit["event"].(doc)["occurred_at"] = triaged
			s.answer["data"] = []doc{rowOf(s), hit}
		}},
		{"duplicate JSON field", search, ErrMalformed, func(s *exchange) { s.raw = `{"data":null,"data":[],"total":0,"next_cursor":null}` }},
		{"oversize reply", search, ErrIncomplete, func(s *exchange) { s.raw = strings.Repeat(" ", maxResponse+1) }},
		{"changed during read", recheck, ErrStale, func(s *exchange) { s.answer["last_activity_at"] = triaged }},
		{"vanished during read", recheck, ErrUnavailable, func(s *exchange) { s.status = 404 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixtureBinding()
			steps := script(b)[:tc.step+1]
			tc.edit(&steps[tc.step])
			c, key := withFixture(t, b, withCoverage(steps, missingCoverage(fixtureCode)))
			got, err := c.Read(t.Context(), key)
			assertFailure(t, got, err, tc.want)
		})
	}
}

func TestExpiredSnoozeIsOpen(t *testing.T) {
	b := fixtureBinding()
	steps := script(b)
	queue := identityReads + len(b.Threads)
	row := rowOf(&steps[queue])
	triage := row["triage"].(doc)
	triage["status"], triage["snooze_until"], triage["checked_at"] = "snoozed", "2025-01-06T11:00:00.000Z", nil
	row["asks"] = []doc{}
	steps[queue+1].answer["data"], steps[queue+1].answer["total"] = []doc{}, 0
	c, key := withFixture(t, b, withCoverage(steps, healthyCoverage(fixtureCode, coverageEvent)...))
	got, err := c.Read(t.Context(), key)
	if err != nil || !got.SignalComplete || got.Complete || len(got.Items) != 1 || len(got.Items[0].Evidence) != 1 || got.Items[0].Evidence[0].Kind != QueueEvidence {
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
			search := identityReads + len(b.Threads) + 1
			steps := script(b)[:search+1]
			failure.path, failure.post = steps[search].path, steps[search].post
			steps[search] = failure
			c, key := withFixture(t, b, withCoverage(steps, missingCoverage(fixtureCode)))
			got, err := c.Read(t.Context(), key)
			assertFailure(t, got, err, ErrUnavailable)
		})
	}
}
