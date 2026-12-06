package actionexec

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/vault"
)

func TestQuestionAndPlaybookClientsDoNotFallBackAndDeclareEgress(t *testing.T) {
	var attempts atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { attempts.Add(1) }))
	defer fake.Close()
	s := SignalSettings{Origin: fake.URL, Actor: "act_01m6a6ft00e40r2081040g2081", Person: "act_01m6a6ft00e40r2081040g2082", Handle: "fixture"}
	u, err := url.Parse(s.Origin)
	if err != nil {
		t.Fatal(err)
	}
	hosts := (Settings{Signal: &s}).Hosts()
	if len(hosts) != 1 || hosts[0].Address != egress.Address(u) || !strings.Contains(hosts[0].Purpose, "GET /api/queue?limit=1&text=false") ||
		!strings.Contains(hosts[0].Purpose, "GET /api/threads/{id}?text=false") || !strings.Contains(hosts[0].Purpose, "POST /api/app-records") ||
		!strings.Contains(hosts[0].Purpose, "GET /api/questions;") || !strings.Contains(hosts[0].Purpose, "POST /api/questions/{id}") {
		t.Fatal("questions must declare reads and writes at the existing approval-app origin")
	}
	const playbookPrefix = "Beacon playbook: "
	_, declared, found := strings.Cut(hosts[0].Purpose, playbookPrefix)
	wantRoutes := []string{
		"GET /api/queue?limit=1&text=false&person={id} (draft asks and unread release FYIs)", "GET /api/playbook", "GET /api/instructions/history",
		"GET /api/routine", "GET /api/log", "GET /api/actors/{id}", "POST /api/playbook/fyi", "POST /api/events",
	}
	if got := strings.Split(declared, "; "); !found || !slices.Equal(got, wantRoutes) {
		t.Fatalf("playbook egress routes: got %q, want %q", got, wantRoutes)
	}

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // State directories are owner-only; t.TempDir follows the umask.
		t.Fatal(err)
	}
	if err := vault.Create(dir); err != nil {
		t.Fatal(err)
	}
	if err := vault.Put(dir, vault.SignalCollectorBinding(s.Origin, s.Handle), "sig_fixture_collector"); err != nil {
		t.Fatal(err)
	}
	if err := vault.Put(dir, vault.SignalRecordBinding(s.Origin, s.Person), "sig_fixture_wrong_actor"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.QuestionReader(dir)(t.Context()); err == nil || got != nil || attempts.Load() != 0 {
		t.Fatal("questions contacted Signal without the correct app binding")
	}
	if got := s.QuestionSender(dir)(t.Context(), approval.FrozenQuestionAnswer{}, nil, time.Now()); got != approval.QuestionNotSent || attempts.Load() != 0 {
		t.Fatal("answer did not fail closed without the correct app binding")
	}
	if err := s.WithPlaybook(t.Context(), dir, func(*approval.SignalPlaybook) error {
		t.Fatal("playbook opened a client without the correct app binding")
		return nil
	}); err == nil || attempts.Load() != 0 {
		t.Fatal("playbook did not fail closed without the correct app binding")
	}
}
