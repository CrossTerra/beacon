package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/outbox"
	"github.com/CrossTerra/beacon/internal/project"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/signal/signaltest"
	"github.com/CrossTerra/beacon/internal/source"
)

const resolutionRules = `rules:
  - {name: watched, match: {type: review_requested}, tier: send, ask: me, close_when_resolved: true}
  - {name: comments, match: {type: commented}, tier: send, ask: me, close_when_resolved: true}
  - {name: mentions, match: {type: mentioned}, tier: send, ask: me}
  - {name: generic, match: {}, tier: send, ask: me, close_by_others: true}
`

type resolutionSource struct {
	fakeSource
	name string
	read func(subject, key string) []source.Item
}

func (s *resolutionSource) Name() string { return s.name }
func (s *resolutionSource) Resolve(_ context.Context, subject, key, _ string) ([]source.Item, error) {
	return s.read(subject, key), nil
}

func resolutionRunner(f *fixture, send bool, srcs ...source.Source) (*Runner, func()) {
	f.t.Helper()
	r, close := f.runner(send, nil)
	var err error
	r.Rules, err = rules.Parse([]byte(resolutionRules))
	if err != nil {
		f.t.Fatal(err)
	}
	r.Sources = srcs
	return r, close
}

func closeBodies(t *testing.T, f *fixture) []project.Body {
	t.Helper()
	var out []project.Body
	for _, e := range f.server.Events() {
		var b project.Body
		if err := json.Unmarshal(e.Body, &b); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(b.Type, ".resolved") {
			var keys map[string]json.RawMessage
			if err := json.Unmarshal(e.Body, &keys); err != nil || len(keys) != 6 || len(b.Closes) != 1 ||
				b.By != nil || len(b.To) != 0 || b.Sealed != nil || b.Open == nil || b.Open.Title != "" {
				t.Fatalf("not a close-only envelope: %s", e.Body)
			}
			out = append(out, b)
		}
	}
	return out
}

func addResolutionAsk(t *testing.T, r *Runner, name, subject, key, typ string, state outbox.State, tweak func(*project.Body)) {
	t.Helper()
	addResolutionAskAt(t, r, name, subject, key, typ, state, tweak, r.Now())
}

func addResolutionAskAt(t *testing.T, r *Runner, name, subject, key, typ string, state outbox.State, tweak func(*project.Body), at time.Time) {
	t.Helper()
	it := source.Item{Source: name, Key: key, Subject: subject, Type: typ, OccurredAt: at}
	rule := r.Rules.Decide(it).Rule
	b, _, err := project.Project(project.Input{Item: it, Rule: rule, Person: r.Person})
	if err != nil {
		t.Fatal(err)
	}
	if tweak != nil {
		tweak(b)
	}
	body, _ := project.Marshal(b)
	decision, _ := json.Marshal(project.Decide(it, rule, false, ""))
	if err := r.Outbox.AppendDecided(outbox.Event, key, subject, rule.Name, body, decision); err != nil {
		t.Fatal(err)
	}
	if state != outbox.Pending {
		if err := r.Outbox.Mark(key, state, "evt_"+key, http.StatusCreated, "", ""); err != nil {
			t.Fatal(err)
		}
	}
}

func TestResolvedOnlyClosesEligibleAskerKeys(t *testing.T) {
	f := newFixture(t)
	const subject = "github:pr:acme/app#1"
	const other = "github:pr:acme/app#2"
	at := f.clock.now().Add(time.Second)
	src := &resolutionSource{name: "github", read: func(_, _ string) []source.Item { t.Fatal("unexpected sweep"); return nil }}
	src.items = []source.Item{
		source.Resolution("github", subject, "r1", at, "github:review-a", "github:external", "github:other-subject", "github:sealed", "github:not-asker", "github:closed", "github:rejected", "github:other-person", "github:unopted"),
		source.Resolution("github", "slack:dm:winton:C1:1", "r2", at),
		source.Resolution("github", "github:pr:acme/app#3", "r3", at),
	}
	r, done := resolutionRunner(f, true, src)
	defer done()
	for _, tc := range []struct {
		key, subject, typ string
		state             outbox.State
		tweak             func(*project.Body)
	}{
		{"review-a", subject, "review_requested", outbox.Sent, nil},
		{"review-b", subject, "review_requested", outbox.Sent, nil},
		{"unopted", subject, "mentioned", outbox.Sent, nil},
		{"other-subject", other, "review_requested", outbox.Sent, nil},
		{"rejected", subject, "review_requested", outbox.Rejected, nil},
		{"other-person", subject, "review_requested", outbox.Sent, func(b *project.Body) { b.To = []string{"@other"} }},
		{"sealed", subject, "review_requested", outbox.Sent, func(b *project.Body) { b.Sealed = &project.Sealed{Level: "owner", Body: "private"} }},
		{"not-asker", subject, "review_requested", outbox.Sent, func(b *project.Body) { b.By = &project.By{Identity: "github:user:dana"} }},
		{"closed", subject, "review_requested", outbox.Sent, nil},
		{"personal", "slack:dm:winton:C1:1", "review_requested", outbox.Sent, nil},
	} {
		addResolutionAsk(t, r, "github", tc.subject, "github:"+tc.key, tc.typ, tc.state, tc.tweak)
	}
	if err := r.Outbox.Append(outbox.Event, "previous", subject, "", []byte(`{"closes":[{"key":"github:closed"}]}`)); err != nil {
		t.Fatal(err)
	}
	if err := r.Outbox.Mark("previous", outbox.Sent, "evt_previous", 201, "", ""); err != nil {
		t.Fatal(err)
	}
	// An ask on the server but absent locally is never looked up or closed.
	if _, err := f.client.Write(context.Background(), []byte(`{"key":"github:external","subject":"github:pr:acme/app#1","type":"external.ask","to":["@winton"],"open":{}}`)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := r.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got := closeBodies(t, f); len(got) != 1 || got[0].Closes[0].Key != "github:review-a" {
		t.Fatalf("closes: %+v", got)
	}
}

func TestResolutionMustFollowAsk(t *testing.T) {
	for _, tc := range []struct {
		name, subject string
		sweep         bool
	}{
		{"jira", "jira:ENG-1", false},
		{"github", "github:pr:acme/app#1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.server.Leases, f.server.LeaseNow = true, f.clock.now
			at := f.clock.now().Add(-time.Hour)
			first := source.Resolution(tc.name, tc.subject, "first", at)
			second := source.Resolution(tc.name, tc.subject, "second", at.Add(2*time.Minute))
			src := &resolutionSource{name: tc.name}
			var evidence []source.Item
			reads := 0
			src.read = func(_, _ string) []source.Item { reads++; return evidence }
			r, done := resolutionRunner(f, true, src)
			defer done()
			key := func(s string) string { return tc.name + ":" + s }
			addResolutionAskAt(t, r, tc.name, tc.subject, key("before"), "commented", outbox.Sent, nil, at.Add(-time.Minute))
			addResolutionAskAt(t, r, tc.name, tc.subject, key("tie"), "commented", outbox.Sent, nil, at)
			addResolutionAskAt(t, r, tc.name, tc.subject, key("unknown"), "commented", outbox.Sent, nil, time.Time{})
			after := source.Item{Source: tc.name, Subject: tc.subject, Key: key("after"), Type: "commented", OccurredAt: at.Add(time.Minute)}
			if tc.sweep {
				addResolutionAskAt(t, r, tc.name, tc.subject, after.Key, after.Type, outbox.Sent, nil, after.OccurredAt)
				f.clock.t = f.clock.t.Add(resolutionAge + time.Second)
				evidence = []source.Item{first}
			} else {
				// The comment arrived in the very pass that observed a previously resolved issue.
				src.items = []source.Item{first, after}
			}
			run := func(want ...string) {
				t.Helper()
				if _, err := r.Run(t.Context()); err != nil {
					t.Fatal(err)
				}
				got := closeBodies(t, f)
				keys := make([]string, 0, len(got))
				for _, b := range got {
					keys = append(keys, b.Closes[0].Key)
				}
				slices.Sort(keys)
				if !slices.Equal(keys, want) {
					t.Fatalf("closed %v, want %v", keys, want)
				}
			}
			run(key("before"))
			afterEntry, exists := r.Outbox.Get(after.Key)
			if !exists || afterEntry.State != outbox.Sent || !afterEntry.Asks || (tc.sweep && reads != 3) {
				t.Fatalf("newer ask was not delivered or sweep did not check it: %+v, reads=%d", afterEntry, reads)
			}

			// Reopening never resurrects the closed ask. A fresh resolution can settle later asks.
			src.items, evidence = nil, nil
			if tc.sweep {
				f.clock.t = f.clock.t.Add(24 * time.Hour)
			}
			run(key("before"))
			if tc.sweep {
				f.clock.t = f.clock.t.Add(24 * time.Hour)
				evidence = []source.Item{second}
			} else {
				src.items = []source.Item{second}
			}
			run(key("after"), key("before"), key("tie"))
		})
	}
}

func TestResolutionSweepDailyCapAcrossSourcesAndRestarts(t *testing.T) {
	f := newFixture(t)
	f.server.Leases, f.server.LeaseNow = true, f.clock.now
	reads := []string{}
	check := func(name string) func(string, string) []source.Item {
		return func(subject, key string) []source.Item {
			reads = append(reads, key)
			return []source.Item{source.Resolution(name, subject, "same", f.clock.now())}
		}
	}
	gh := &resolutionSource{name: "github", read: check("github")}
	jr := &resolutionSource{name: "jira", read: check("jira")}
	r, done := resolutionRunner(f, true, gh, jr)
	for i := range resolutionDailyCap + 1 {
		name, subject := "github", fmt.Sprintf("github:pr:acme/app#%d", i+1)
		if i >= 60 {
			name, subject = "jira", fmt.Sprintf("jira:ENG-%d", i+1)
		}
		addResolutionAsk(t, r, name, subject, fmt.Sprintf("%s:%03d", name, i), "review_requested", outbox.Sent, nil)
	}
	f.clock.t = f.clock.t.Add(resolutionAge)
	if _, err := r.Run(context.Background()); err != nil || len(reads) != 0 {
		t.Fatalf("at exactly seven days: reads=%d err=%v", len(reads), err)
	}
	f.clock.t = f.clock.t.Add(time.Second)
	// Jira has 41 candidates and can use its entire share; GitHub can borrow the other nine slots.
	if _, err := r.Process(context.Background(), []Gathered{{Source: gh}}); err != nil || len(reads) != 59 {
		t.Fatalf("first source: reads=%d err=%v", len(reads), err)
	}
	done()
	r, done = resolutionRunner(f, true, gh, jr)
	if _, err := r.Process(context.Background(), []Gathered{{Source: jr}}); err != nil || len(reads) != resolutionDailyCap {
		t.Fatalf("after restart: reads=%d err=%v", len(reads), err)
	}
	done()
	r, done = resolutionRunner(f, true, gh, jr)
	defer done()
	if _, err := r.Run(context.Background()); err != nil || len(reads) != resolutionDailyCap {
		t.Fatalf("same day: reads=%d err=%v", len(reads), err)
	}
	f.clock.t = f.clock.t.Add(24 * time.Hour)
	if _, err := r.Run(context.Background()); err != nil || len(reads) != resolutionDailyCap+1 {
		t.Fatalf("next day: reads=%d err=%v", len(reads), err)
	}
	got := closeBodies(t, f)
	if len(got) != len(reads) {
		t.Fatalf("wrote %d closes for %d reads", len(got), len(reads))
	}
}

func TestResolutionSweepReservesSlotsForLaterSourceLoops(t *testing.T) {
	f := newFixture(t)
	f.server.Leases, f.server.LeaseNow = true, f.clock.now
	reads := map[string][]string{}
	check := func(name string) func(string, string) []source.Item {
		return func(_, key string) []source.Item {
			reads[name] = append(reads[name], key)
			return nil // Persistent backlog: no ask closes or leaves the rotation.
		}
	}
	gh := &resolutionSource{name: "github", read: check("github")}
	jr := &resolutionSource{name: "jira", read: check("jira")}
	r, done := resolutionRunner(f, true, gh, jr)
	for i := range resolutionDailyCap + 1 {
		addResolutionAsk(t, r, "github", fmt.Sprintf("github:pr:acme/app#%d", i+1), fmt.Sprintf("github:%03d", i), "commented", outbox.Sent, nil)
		addResolutionAsk(t, r, "jira", fmt.Sprintf("jira:ENG-%d", i+1), fmt.Sprintf("jira:%03d", i), "commented", outbox.Sent, nil)
	}
	f.clock.t = f.clock.t.Add(resolutionAge + time.Second)
	const share = resolutionDailyCap / 2
	pass := func(s source.Source, github, jira int) {
		t.Helper()
		if _, err := r.Process(t.Context(), []Gathered{{Source: s}}); err != nil {
			t.Fatal(err)
		}
		if len(reads["github"]) != github || len(reads["jira"]) != jira {
			t.Fatalf("after %s: read %d GitHub and %d Jira asks, want %d and %d", s.Name(), len(reads["github"]), len(reads["jira"]), github, jira)
		}
	}
	pass(gh, share, 0)
	pass(gh, share, 0)
	done()
	r, done = resolutionRunner(f, true, gh, jr)
	defer done()
	pass(gh, share, 0)
	pass(jr, share, share)
	pass(jr, share, share)
	f.clock.t = f.clock.t.Add(24 * time.Hour)
	pass(jr, share, resolutionDailyCap)
	pass(gh, resolutionDailyCap, resolutionDailyCap)
	for name, keys := range reads {
		slices.Sort(keys)
		if len(slices.Compact(keys)) != resolutionDailyCap {
			t.Fatalf("%s repeated a key ahead of unvisited asks", name)
		}
	}
}

func TestResolutionPendingReplaysSameBytes(t *testing.T) {
	f := newFixture(t)
	const subject = "jira:ENG-1"
	src := &resolutionSource{name: "jira", read: func(_, _ string) []source.Item { t.Fatal("unexpected sweep"); return nil }}
	src.items = []source.Item{source.Resolution("jira", subject, "first", f.clock.now().Add(time.Second))}
	r, done := resolutionRunner(f, true, src)
	addResolutionAsk(t, r, "jira", subject, "ask", "review_requested", outbox.Replayed, nil)
	f.server.Script = func(_ int, req signaltest.Request) signaltest.Reply {
		if strings.HasPrefix(req.Key, "jira:resolved:") {
			return signaltest.Reply{Status: 503, Apply: true}
		}
		return signaltest.Reply{}
	}
	if _, err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	pending := r.Outbox.PendingEvents()
	if len(pending) != 1 {
		t.Fatalf("pending = %v", pending)
	}
	done()
	f.server.Script = nil
	src.items = []source.Item{source.Resolution("jira", subject, "different-version", f.clock.now().Add(time.Second))}
	r, done = resolutionRunner(f, true, src)
	defer done()
	if _, err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	e, ok := r.Outbox.Get(pending[0].Key)
	if !ok || e.State != outbox.Replayed || !bytes.Equal(e.Body, pending[0].Body) {
		t.Fatalf("unstable replay: %+v", e)
	}
	if got := closeBodies(t, f); len(got) != 1 || !slices.Equal(got[0].Closes, []project.Ref{{Key: "ask"}}) {
		t.Fatalf("closes: %+v", got)
	}
}
