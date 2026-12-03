package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/vault"
)

func TestGoogleActionsDoctorFindings(t *testing.T) {
	for _, code := range []string{"google_actions_unauthorized", "google_actions_scope_mismatch", "google_actions_same_client", "google_actions_account_mismatch", "google_actions_read_missing"} {
		r := doctorReport{}
		r.googleActionsFinding(approval.Refusal{Code: code, Detail: "fixture-secret"})
		if r.exit != 1 || len(r.Findings) != 1 || r.Findings[0].Code != code || r.Findings[0].Who != "person" || r.Findings[0].Fix == "" {
			t.Fatalf("unexpected doctor finding: %+v", r.Findings)
		}
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "action-providers.json"), []byte(`{"google":{"account":"owner@example.test"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	r := doctorReport{}
	s, err := actionexec.LoadSettings(dir)
	if err != nil {
		t.Fatal(err)
	}
	r.inspectGoogleActions(context.Background(), dir, s.Google, true, func([]string) http.RoundTripper { return nil })
	if len(r.Findings) != 1 || r.Findings[0].Code != "google_actions_read_missing" {
		t.Fatal("missing vault was not diagnosed")
	}
}

func TestGoogleActionsDoctorReportsVaultErrorsAsInconclusive(t *testing.T) {
	for err, code := range map[error]string{vault.ErrAmbiguous: "vault_ambiguous", vault.ErrUnreadable: "vault_unreadable",
		vault.ErrLocked: "vault_locked", vault.ErrKeyMissing: "vault_key_missing", vault.ErrPartial: "vault_incomplete",
		approval.Refusal{Code: "google_actions_read_invalid"}: "google_actions_read_invalid"} {
		r := doctorReport{}
		r.googleActionsFinding(err)
		if r.exit != 2 || len(r.Findings) != 1 || r.Findings[0].Code != code || strings.Contains(r.Findings[0].Fix, "Connect") {
			t.Fatalf("vault failure treated as a missing grant: %+v", r.Findings)
		}
	}
}

func TestGoogleActionsDoctorRequiresExplicitOptIn(t *testing.T) {
	f := newDoctorFixture(t)
	_ = f.a.main(t.Context(), []string{"doctor", "--google-actions"})
	if !strings.Contains(f.stdout.String(), "Google actions: not configured") {
		t.Fatal("doctor did not explain the provider is not configured")
	}
	f.stdout.Reset()
	f.write(filepath.Join(f.dir, "action-providers.json"), `{"google":{"account":"owner@example.test"}}`, 0600)
	f.a.transport = func([]string) http.RoundTripper { return nil } // the fixture has no readable vault
	_ = f.a.main(t.Context(), []string{"doctor", "--json"})
	if strings.Contains(f.stdout.String(), `"google_actions_read_missing"`) || !strings.Contains(f.stdout.String(), `"google_actions":"not_checked"`) {
		t.Fatal("default doctor probed the Google action slot")
	}
	f.stdout.Reset()
	_ = f.a.main(t.Context(), []string{"doctor", "--google-actions", "--json"})
	if !strings.Contains(f.stdout.String(), `"vault_unreadable"`) || strings.Contains(f.stdout.String(), `"google_actions_read_missing"`) {
		t.Fatal("doctor did not distinguish the unreadable fixture vault from a missing grant")
	}
}
