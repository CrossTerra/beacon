package approvalserve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/vault"
)

func TestServiceOpenQuestions(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	const app = "act_01m6a6ft00e40r2081040g2082"
	const older = "evt_01m6a6ft00e40r2081040g2083"
	const newer = "evt_01m6a6ft00e40r2081040g2084"
	const thread = "thr_01m6a6ft00e40r2081040g2085"
	const key = "sig_fixture_approval_app"
	const private = "sealed-text-must-not-render"
	const script = "<script>questionFixture()</script>"
	long := strings.Repeat("界", 3997) + "END"
	var diagnostic bytes.Buffer
	var lists, threads atomic.Int32
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", key), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+key {
			t.Error("question poll did not use the approval-app credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET " + approval.SignalCapabilitiesPath:
			http.NotFound(w, r)
		case "GET /api/questions":
			w.WriteHeader(http.StatusNotFound) // pre-162 Signal: read-only fallback
		case "GET /api/queue?limit=1&text=false&person=" + person:
			fmt.Fprintf(w, `{"person":{"id":%q},"playbook_asks":[],"playbook_fyis":[]}`, person)
		case "GET /api/queue?limit=1&text=false":
			lists.Add(1)
			event := func(id, at string, sealed any, prompts ...any) map[string]any {
				return map[string]any{"id": id, "type": "question.asked", "thread_id": thread, "to": []string{person},
					"actor":      map[string]string{"name": "<Agent>\u202e", "avatar_url": "https://not-an-egress.test/image"},
					"created_at": at, "occurred_at": "2026-11-29T00:00:00Z", "sealed": sealed,
					"metadata": map[string]any{"questions": prompts}}
			}
			answer := map[string]any{"person": map[string]string{"id": person}, "data": []any{map[string]string{"title": "ignored triage"}},
				"questions": []any{
					event(newer, "2026-12-02T12:00:00Z", map[string]any{"level": "owner+agents", "opened": true},
						map[string]string{"header": private, "question": private}),
					event(older, "2026-12-02T11:00:00Z", nil,
						map[string]any{"header": "<header>\u202e", "question": script + "\u202e", "options": []map[string]string{{"label": "<Choice>", "description": "<description>\u202e"}}},
						map[string]any{"header": "Long question", "question": long, "options": []any{}}),
				}}
			if err := json.NewEncoder(w).Encode(answer); err != nil {
				t.Error("could not write fixture response")
			}
		case "GET /api/threads/" + thread + "?text=false":
			threads.Add(1)
			fmt.Fprintf(w, `{"id":%q,"title":"<Thread>\u202e"}`, thread)
		default:
			t.Error("unexpected route or method at fake Signal")
			http.NotFound(w, r)
		}
	}), "capability_discovery", "questions", "question_legacy_fallback", "playbook_inbox")
	t.Cleanup(fake.Close)
	opts := options(t)
	opts.Diagnostics = &diagnostic
	must(t, os.WriteFile(filepath.Join(opts.StateDir, "action-providers.json"),
		[]byte(fmt.Sprintf(`{"signal":{"origin":%q,"actor_id":%q,"person_id":%q,"handle":"fixture"}}`, fake.URL, app, person)), 0o600))
	must(t, vault.Create(opts.StateDir))
	must(t, vault.Put(opts.StateDir, vault.SignalCollectorBinding(fake.URL, "fixture"), "sig_fixture_collector"))
	must(t, vault.Put(opts.StateDir, vault.SignalRecordBinding(fake.URL, app), key))
	notices := make(chan string, 4)
	opts.Notify = func(ctx context.Context, message string) {
		select {
		case notices <- message:
		case <-ctx.Done():
		}
	}
	b, stop := signInBrowser(t, opts)
	defer stop()
	select {
	case got := <-notices:
		if got != "2 questions waiting" {
			t.Fatal("notification was not a count alone")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("background poll did not notify")
	}
	res, page := b.request("GET", "/", nil, http.StatusOK)
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Error("question page can be cached")
	}
	for _, want := range []string{"Needs you · 2", "(agent's text, untrusted)", "<bdi>&lt;Agent&gt;⟨U&#43;202E⟩</bdi>",
		"<bdi>&lt;Thread&gt;⟨U&#43;202E⟩</bdi>", "<bdi>&lt;header&gt;⟨U&#43;202E⟩</bdi>", "&lt;script&gt;questionFixture()&lt;/script&gt;⟨U&#43;202E⟩",
		"<bdi>&lt;Choice&gt;</bdi>", "<bdi>&lt;description&gt;⟨U&#43;202E⟩</bdi>", "<bdi>" + long + "</bdi>", "Sealed — answer in Signal",
		`href="` + fake.URL + `/e/` + older + `" rel="noreferrer">Answer in Signal`, `href="` + fake.URL + `/e/` + newer + `" rel="noreferrer">Answer in Signal`} {
		if !strings.Contains(page, want) {
			t.Errorf("page missing an expected value (%.100s)", want)
		}
	}
	section, incoming := strings.Index(page, `id="pending-rows"`), strings.Index(page, `id="incoming"`)
	first, second := strings.Index(page, older), strings.Index(page, newer)
	if section < 0 || first <= section || second <= first || incoming <= second || strings.Contains(page[section:incoming], "<input") {
		t.Error("question cards are not read-only and ordered in Needs you")
	}
	for _, forbidden := range []string{script, "\u202e", private, key, "not-an-egress.test", "ignored triage"} {
		if strings.Contains(page, forbidden) {
			t.Error("page included raw or excluded fixture content")
		}
	}
	b.cookie = nil
	_, unsigned := b.request("GET", "/", nil, http.StatusUnauthorized)
	for _, forbidden := range []string{"Agent questions", "questions waiting", "questionFixture", older, newer, "Answer in Signal"} {
		if strings.Contains(unsigned, forbidden) {
			t.Error("signed-out browser could see question data")
		}
	}
	if lists.Load() != 1 || threads.Load() != 1 {
		t.Error("browser access caused an extra Signal read")
	}
	stop()
	if diagnostic.Len() != 0 {
		t.Error("question checks or rendering logged diagnostics")
	}
}

func TestQuestionPollerReplacesSnapshotAndNotifiesOnlyNewQuestions(t *testing.T) {
	a := approval.OpenQuestion{ID: "first", Asker: "not a notification"}
	b := approval.OpenQuestion{ID: "second", ThreadTitle: "not a notification either"}
	var next []approval.OpenQuestion
	var nextErr error
	var notices []string
	p := questionPoller{
		read:   func(context.Context) ([]approval.OpenQuestion, error) { return next, nextErr },
		notify: func(_ context.Context, s string) { notices = append(notices, s) },
	}
	refresh := func(result []approval.OpenQuestion, err error, available bool) {
		t.Helper()
		next, nextErr = result, err
		p.refresh(t.Context())
		got, ok := p.snapshot()
		if ok != available || len(got) != len(result) {
			t.Fatalf("wrong snapshot: available=%t count=%d", ok, len(got))
		}
	}
	refresh([]approval.OpenQuestion{a}, nil, true)
	refresh([]approval.OpenQuestion{a}, nil, true)
	refresh(nil, errors.New("upstream question text"), false)
	refresh([]approval.OpenQuestion{a}, nil, true)
	refresh([]approval.OpenQuestion{a, b}, nil, true)
	refresh([]approval.OpenQuestion{b}, nil, true)
	refresh(nil, nil, true)
	if strings.Join(notices, "; ") != "1 question waiting; 2 questions waiting" {
		t.Fatal("notifications were repeated, missed, or not counts only")
	}
}

func TestClosedQuestionDoesNotReappearFromInFlightPoll(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	list := []approval.OpenQuestion{{ID: "first"}, {ID: "second"}}
	p := questionPoller{latest: &list, read: func(context.Context) ([]approval.OpenQuestion, error) {
		close(started)
		<-release
		return list, nil
	}}
	done := make(chan struct{})
	go func() { defer close(done); p.refresh(t.Context()) }()
	<-started
	p.remove("first")
	assertRemoved := func() {
		t.Helper()
		if got, ok := p.snapshot(); !ok || len(got) != 1 || got[0].ID != "second" {
			t.Fatal("closed question still visible")
		}
	}
	assertRemoved()
	close(release)
	<-done
	assertRemoved()
	if len(list) != 2 || list[0].ID != "first" {
		t.Fatal("mutated shared snapshot")
	}
}

// The poller says when a question leaves the inbox, only from a successful read or an answer here, and reads
// again at once when asked (DEC-126).
func TestQuestionPollerReportsEndedQuestionsAndChecksNow(t *testing.T) {
	a, b := approval.OpenQuestion{ID: "first"}, approval.OpenQuestion{ID: "second"}
	var next []approval.OpenQuestion
	var nextErr error
	var ended []string
	reads := make(chan struct{}, 10)
	p := &questionPoller{
		read: func(context.Context) ([]approval.OpenQuestion, error) {
			reads <- struct{}{}
			return next, nextErr
		},
		ended: func(id string) { ended = append(ended, id) },
		now:   make(chan struct{}, 1),
	}
	step := func(result []approval.OpenQuestion, err error, want string) {
		t.Helper()
		next, nextErr = result, err
		p.refresh(t.Context())
		<-reads
		if got := strings.Join(ended, ","); got != want {
			t.Fatalf("ended %q, want %q", got, want)
		}
	}
	step([]approval.OpenQuestion{a, b}, nil, "")
	step(nil, errors.New("unavailable"), "") // an unavailable inbox ends nothing
	step([]approval.OpenQuestion{b}, nil, "first")
	p.remove("second") // answered here
	if got := strings.Join(ended, ","); got != "first,second" {
		t.Fatalf("an answer here was not reported: %q", got)
	}
	// checkNow wakes the polling loop before its interval.
	next, nextErr = nil, nil
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = p.run(ctx) }()
	<-reads // the first read at start
	p.checkNow()
	select {
	case <-reads:
	case <-time.After(5 * time.Second):
		t.Fatal("checkNow did not read again")
	}
}
