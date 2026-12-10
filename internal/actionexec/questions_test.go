package actionexec

import (
	"net/http"
	"net/url"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/vault"
)

func TestQuestionAndPlaybookClientsDoNotFallBackAndDeclareEgress(t *testing.T) {
	var attempts atomic.Int32
	fake := egresstest.NewSignalServer(t, egresstest.Bearers{"sig_fixture_collector": "collector", "sig_fixture_wrong_actor": "approval_app"},
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { attempts.Add(1) }))
	defer fake.Close()
	s := SignalSettings{Origin: fake.URL, Actor: "act_01m6a6ft00e40r2081040g2081", Person: "act_01m6a6ft00e40r2081040g2082", Handle: "fixture"}
	u, err := url.Parse(s.Origin)
	if err != nil {
		t.Fatal(err)
	}
	hosts := (Settings{Signal: &s}).Hosts()
	if len(hosts) != 1 || hosts[0].Address != egress.Address(u) {
		t.Fatal("questions and playbook must use the existing approval-app origin")
	}
	wantPlaybook := []string{
		"GET /api/queue?limit=1&text=false&person={id}", "GET /api/playbook", "GET /api/instructions/history",
		"GET /api/routine", "GET /api/log", "GET /api/actors/{id}", "POST /api/playbook/fyi", "POST /api/events",
	}
	playbook, err := approval.PlaybookEgress(s.Origin)
	if err != nil || !slices.Equal(playbook.Routes, wantPlaybook) {
		t.Fatalf("playbook egress routes: got %q, want %q (error: %v)", playbook.Routes, wantPlaybook, err)
	}
	for _, route := range append(wantPlaybook, "GET /api/queue?limit=1&text=false", "GET /api/threads/{id}?text=false",
		"POST /api/app-records", "GET /api/questions", "POST /api/questions/{id}") {
		if !slices.Contains(hosts[0].Routes, route) {
			t.Errorf("approval-app egress is missing %s", route)
		}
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
	err = s.WithPlaybook(t.Context(), dir, func(*approval.SignalPlaybook) error {
		t.Fatal("playbook opened a client without the correct app binding")
		return nil
	})
	if stage, status, _ := approval.PlaybookInboxDiagnostic(err); stage != "key" || status != 0 || attempts.Load() != 0 {
		t.Fatal("playbook did not fail closed without the correct app binding")
	}
}
