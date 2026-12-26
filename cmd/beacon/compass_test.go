package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/compass"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/slack/slacktest"
	"github.com/CrossTerra/beacon/internal/source"
)

// compassFixture runs beacon compass against a fake Slack, a fake GitHub and a stand-in for compass. Set
// BEACON_TEST_COMPASS to a real compass to use that instead.
type compassFixture struct {
	*testing.T
	home, cfg, program string
	real, refuse       bool
	batches            []compass.Batch // what the stand-in accepted
	now                time.Time
	slack              *slacktest.Server
	github             map[string]string // path to answer; anything else is an empty list
	out, errOut        strings.Builder
}

const compassPR = `{"id":70,"number":7,"title":"Rotate alerts","html_url":"https://github.com/acme/app/pull/7","state":"open","mergeable":true,
	"user":{"login":"winton"},"created_at":"2026-11-08T09:00:00Z","head":{"ref":"ENG-1-alerts","sha":"abc"},
	"base":{"ref":"main","repo":{"id":1,"full_name":"acme/app"}}}`

func newCompassFixture(t *testing.T) *compassFixture {
	f := &compassFixture{T: t, home: t.TempDir(), slack: slacktest.New(t), now: time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)}
	t.Setenv("HOME", f.home)
	f.program = os.Getenv("BEACON_TEST_COMPASS")
	if f.real = f.program != ""; !f.real {
		f.program = "/bin/sh" // found on every machine, and never run
	}
	dir := t.TempDir()
	f.cfg = filepath.Join(dir, "config.yaml")
	github := "  - kind: github\n    repos: [acme/app]\n"
	config := strings.Replace(slackConfig, "    slack: slack:user:U0WINTON\n", "    slack: slack:user:U0WINTON\n    github: github:user:winton\n", 1)
	must(t, os.WriteFile(f.cfg, []byte(config+slackSource+github), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "rules.yaml"), []byte("rules: []\n"), 0o600))
	f.github = map[string]string{
		"/user": `{"login":"winton"}`,
		"/search/issues": `{"total_count":1,"items":[{"number":7,"updated_at":"2026-11-08T11:59:00Z","user":{"login":"winton"},
			"repository_url":"https://api.github.com/repos/acme/app","pull_request":{"url":"x"}}]}`,
		"/repos/acme/app/pulls/7":                  compassPR,
		"/repos/acme/app/commits/abc/check-suites": `{"check_suites":[]}`,
	}
	return f
}

// RoundTrip answers for GitHub and lets the fake Slack through. Signal is on the guard's list of allowed hosts, so this
// is what fails the test if beacon compass ever contacts it.
// Non-Signal fixture: beacon compass must reach only Slack and GitHub, and any other host fails the test.
func (f *compassFixture) RoundTrip(r *http.Request) (*http.Response, error) {
	if "http://"+r.URL.Host == f.slack.URL {
		return http.DefaultTransport.RoundTrip(r)
	}
	if r.URL.Host != "api.github.com" {
		f.Errorf("beacon compass contacted %s", r.URL.Host)
		return nil, errors.New("not a host beacon compass may contact")
	}
	if r.Method != http.MethodGet {
		f.Errorf("%s %s: Beacon only reads", r.Method, r.URL)
	}
	w := httptest.NewRecorder()
	w.Header().Set("Date", f.now.Format(http.TimeFormat))
	if body, ok := f.github[r.URL.Path]; !ok {
		io.WriteString(w, `[]`)
	} else if body == "" {
		w.WriteHeader(http.StatusUnauthorized)
	} else {
		io.WriteString(w, body)
	}
	return w.Result(), nil
}

func (f *compassFixture) sync(want int, args ...string) {
	f.Helper()
	f.out.Reset()
	f.errOut.Reset()
	store := keychain.NewMemory()
	store.Put(keychain.SlackAccount(slacktest.Workspace, slacktest.User), slacktest.Token)
	store.Put(keychain.SourceAccount("github"), "ghp_fixture")
	a := &app{
		stdin: strings.NewReader(""), stdout: &f.out, stderr: &f.errOut, now: func() time.Time { return f.now },
		keychain:  func() (keychain.Store, error) { return store, nil },
		transport: func(allowed []string) http.RoundTripper { return egress.Guard(allowed, f) },
		slackBase: f.slack.URL, sleep: func(context.Context, time.Duration) error { return nil },
	}
	if !f.real {
		a.compassExec = f.fakeCompass
	}
	args = append([]string{"compass", "--config", f.cfg, "--compass", f.program, "--once"}, args...)
	if code := a.main(context.Background(), args); code != want {
		f.Fatalf("exit %d, want %d\n%s%s", code, want, f.out.String(), f.errOut.String())
	}
}

// fakeCompass does enough of compass ingest to hold Beacon to its contract.
func (f *compassFixture) fakeCompass(_ context.Context, _ string, stdin []byte, args ...string) ([]byte, error) {
	at := func(name, account string) string {
		position := ""
		for _, b := range f.batches {
			if b.Source == name && b.Account == account && b.Next != "" {
				position = b.Next
			}
		}
		return position
	}
	if len(args) == 4 && args[1] == "--position" {
		return json.Marshal(map[string]string{"position": at(args[2], args[3])})
	}
	if f.refuse {
		return nil, errors.New("compass refused it: the disk is full")
	}
	decoder := json.NewDecoder(bytes.NewReader(stdin))
	decoder.DisallowUnknownFields()
	var b compass.Batch
	if err := decoder.Decode(&b); err != nil {
		return nil, err
	}
	if b.From != at(b.Source, b.Account) || (b.Next == "" && b.Error == "") {
		return nil, errors.New("the position has moved")
	}
	seen := map[string]bool{}
	for _, old := range f.batches {
		for _, e := range old.Events {
			seen[e.Key] = true
		}
	}
	out := compass.Ingested{}
	for _, e := range b.Events {
		if e.Key == "" || e.Object == "" || e.Subject == "" || e.Type == "" || e.OccurredAt.IsZero() {
			return nil, fmt.Errorf("an event is incomplete: %+v", e)
		}
		if seen[e.Key] {
			out.Repeated++
		} else {
			out.Saved++
		}
		seen[e.Key] = true
	}
	f.batches = append(f.batches, b)
	return json.Marshal(out)
}

func (f *compassFixture) events(from int) map[string]compass.Event {
	out := map[string]compass.Event{}
	for _, b := range f.batches[from:] {
		for _, e := range b.Events {
			out[e.Type+" "+e.Title+" "+e.Body] = e
		}
	}
	return out
}

func (f *compassFixture) needsFake() {
	f.Helper()
	if f.real {
		f.Skip("reads the stand-in's record of what it was sent")
	}
}

func TestCompassGetsEverythingWithItsText(t *testing.T) {
	f := newCompassFixture(t)
	f.needsFake()
	f.sync(0)
	got := f.events(0)
	reply, ok := got["slack.message Thread reply from Bob Ross in #eng Thanks, also see https://github.com/acme/app/pull/7"]
	if !ok {
		t.Fatalf("the thread reply is missing: %v", got)
	}
	if reply.Subject != "slack:C0ENG:1794120000.000500" || reply.Object != "C0ENG:1794134400.000700" ||
		!slices.Contains(reply.References, "github:pr:acme/app#7") || !strings.HasPrefix(reply.URL, "https://acme.slack.com/") {
		t.Fatalf("thread reply: %+v", reply)
	}
	opened, ok := got["github.opened Opened: Rotate alerts "]
	if !ok || opened.Subject != "github:pr:acme/app#7" || opened.State["state"] != "open" || opened.URL != "https://github.com/acme/app/pull/7" {
		t.Fatalf("opened: %+v", opened)
	}
	for _, e := range got {
		if strings.HasPrefix(e.Type, "github.snapshot") || strings.HasPrefix(e.Subject, "slack:C0REVIEW:2026") {
			t.Fatalf("%s on %s is only for Signal", e.Type, e.Subject)
		}
	}
	// None of the collector's own state is written: its cursors, outbox and lease belong to beacon run.
	if _, err := os.Stat(filepath.Join(filepath.Dir(f.cfg), "state")); !os.IsNotExist(err) {
		t.Fatalf("the collector's state directory was touched: %v", err)
	}
	if out := f.out.String() + f.errOut.String(); strings.Contains(out, "alerts") || strings.Contains(out, "Bob") {
		t.Fatalf("content was printed:\n%s", out)
	}
}

func TestCompassReadsOnFromWhereItGotTo(t *testing.T) {
	f := newCompassFixture(t)
	f.sync(0)
	f.now = f.now.Add(10 * time.Minute)
	f.github["/repos/acme/app/issues/7/timeline"] = `[
		{"id":1,"event":"commented","user":{"login":"dana"},"body":"Looks right","created_at":"2026-11-08T12:05:00Z"}]`
	f.sync(0)
	if !strings.Contains(f.out.String(), "github: 1 saved") || strings.Contains(f.out.String(), "conflicting") {
		t.Fatalf("second pass:\n%s", f.out.String())
	}
	f.github["/repos/acme/app/issues/7/timeline"] = strings.Replace(f.github["/repos/acme/app/issues/7/timeline"], "Looks right", "Looks wrong", 1)
	f.sync(0)
	if !strings.Contains(f.out.String(), "github: 1 saved") || strings.Contains(f.out.String(), "conflicting") {
		t.Fatalf("an edit is another version, not a conflict:\n%s", f.out.String())
	}
	f.sync(0)
	if !strings.Contains(f.out.String(), "github: 0 saved") || !strings.Contains(f.out.String(), "slack: 0 saved") {
		t.Fatalf("nothing changed:\n%s", f.out.String())
	}
}

func TestCompassHearsAboutFailures(t *testing.T) {
	f := newCompassFixture(t)
	f.sync(0)
	before := f.batches
	f.github["/user"] = ""
	f.sync(1)
	if !strings.Contains(f.errOut.String(), "github: Beacon couldn't read it (source_unauthorized)") || !strings.Contains(f.out.String(), "slack: 0 saved") {
		t.Fatalf("one source's failure must not stop the other:\n%s%s", f.out.String(), f.errOut.String())
	}
	f.needsFake()
	last := f.batches[len(f.batches)-1]
	if last.Source != "github" || last.Next != "" || last.Error == "" || last.From != before[1].Next {
		t.Fatalf("the failure was reported as %+v", last)
	}

	// Compass refuses the save. The position is Compass's, so the next pass reads it all again.
	f.github["/user"] = `{"login":"winton"}`
	f.refuse = true
	f.sync(1)
	if !strings.Contains(f.errOut.String(), "compass refused it: the disk is full") {
		t.Fatal(f.errOut.String())
	}
	f.refuse = false
	f.sync(0)
}

func TestCompassStoryJoinsThePullRequestAndItsThread(t *testing.T) {
	f := newCompassFixture(t)
	if !f.real {
		t.Skip("set BEACON_TEST_COMPASS to a real compass")
	}
	f.sync(0)
	command := exec.Command(f.program, "story", "https://github.com/acme/app/pull/7", "--json")
	command.Env = []string{"HOME=" + f.home}
	data, err := command.Output()
	must(t, err)
	var story struct {
		Events []compassStoryEvent `json:"events"`
	}
	must(t, json.Unmarshal(data, &story))
	var types []string
	for _, e := range story.Events {
		types = append(types, e.Type)
	}
	if !slices.Contains(types, "github.opened") || !slices.Contains(types, "slack.message") {
		t.Fatalf("the story has %v", types)
	}
}

type compassStoryEvent struct {
	Type string `json:"type"`
}

func TestCompassKeepsOldThingsOutOfTheNews(t *testing.T) {
	synced := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	old := compass.Event{Key: "old", OccurredAt: synced.Add(-compassNewsAge - time.Minute)}
	late := compass.Event{Key: "late", OccurredAt: synced.Add(-time.Hour)}
	history, news := splitHistory([]compass.Event{old, late}, synced.Add(-compassNewsAge))
	if len(history) != 1 || history[0].Key != "old" || len(news) != 1 || news[0].Key != "late" {
		t.Fatalf("history %v, news %v", history, news)
	}
}

func TestCompassSaysWhatWasNotRead(t *testing.T) {
	later, never := unread(source.Collected{Reach: &source.Reach{Total: 9, Never: 2, Gaps: 1}, Cut: true, Dropped: 4})
	if later != "still catching up on 3 of 9 conversations" || !strings.Contains(never, "limit") || !strings.Contains(never, "4 items") {
		t.Fatalf("later %q, never %q", later, never)
	}
	if later, never = unread(source.Collected{Reach: &source.Reach{Total: 9, Read: 3, Waiting: 6}}); later != "" || never != "" {
		t.Fatalf("a quiet channel waiting its turn isn't missing: %q %q", later, never)
	}
}

func TestCompassNeedsTheProgramAndASource(t *testing.T) {
	f := newCompassFixture(t)
	f.program = filepath.Join(f.home, "missing")
	f.sync(1)
	if !strings.Contains(f.errOut.String(), "the compass program wasn't found") || len(f.slack.Requests()) != 0 {
		t.Fatal(f.errOut.String())
	}
}
