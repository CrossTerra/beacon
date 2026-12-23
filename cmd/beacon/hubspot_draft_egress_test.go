package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actionexec"
)

func TestHubSpotDraftEgress(t *testing.T) {
	dir := previewTemp(t)
	must(t, os.WriteFile(filepath.Join(dir, "action-providers.json"), []byte(`{"hubspot":{"portal":123,"account":"owner@example.test"}}`), 0o600))
	a, out, stderr := previewCLI()
	if code := a.main(t.Context(), []string{"egress", "--state-dir", dir}); code != 0 {
		t.Fatalf("egress exited %d: %s", code, stderr)
	}
	if !strings.Contains(out.String(), "api.hubapi.com:443") {
		t.Fatalf("missing HubSpot host in egress: %s", out)
	}
	settings, err := actionexec.LoadSettings(dir)
	must(t, err)
	hosts := settings.Hosts()
	if len(hosts) != 1 {
		t.Fatal("unexpected hosts in inventory")
	}
	routes := strings.Join(hosts[0].Routes, "\n")
	for _, want := range []string{"GET /account-info/2026-09/details", "POST /marketing/emails/2026-09/clone", "PATCH /marketing/emails/2026-09/{emailId}"} {
		if !strings.Contains(routes, want) {
			t.Errorf("egress omitted %s", want)
		}
	}
	if strings.Contains(routes, "publish") || strings.Contains(routes, "single-send") {
		t.Fatal("send route in inventory")
	}
}
