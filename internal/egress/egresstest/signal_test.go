package egresstest

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSignalContractRejectsUnlistedRequests(t *testing.T) {
	calls := signalInventory(t).Calls
	const collectorEvent = `{"subject":"fixture:work","type":"fixture.changed","key":"fixture:1","occurred_at":"2026-01-01T00:00:00Z","open":{"title":"Work"},"metadata":{"fields":{"title":"Work"}}}`
	for _, tc := range []struct {
		name, method, path, role, body string
		ok                             bool
	}{
		{"selection", "POST", "/api/questions/evt_fixture", "approval_app", `{"answers":[{"selected":["Yes"]}],"assertion":{"at":"fixture"}}`, true},
		{"extra selection field", "POST", "/api/questions/evt_fixture", "approval_app", `{"answers":[{"selected":["Yes"],"header":"fixture"}]}`, false},
		{"dotted key is not a path", "POST", "/api/app-records", "approval_app", `{"sealed.level":"fixture"}`, false},
		{"bad query key", "GET", "/api/questions?text=true", "approval_app", "", false},
		{"fallback selector", "GET", "/api/queue?text=false&limit=1", "approval_app", "", true},
		{"unsealing selector", "GET", "/api/queue?text=true&limit=1", "approval_app", "", false},
		{"missing selector", "GET", "/api/queue?limit=1", "approval_app", "", false},
		{"duplicate selector", "GET", "/api/queue?text=false&text=false&limit=1", "approval_app", "", false},
		{"unknown token", "GET", "/api/questions", "unknown", "", false},
		{"missing authorization", "GET", "/api/questions", "", "", false},
		{"wrong role", "GET", "/api/questions", "collector", "", false},
		{"collector event", "POST", "/api/events", "collector", collectorEvent, true},
		{"approval app cannot send collector event", "POST", "/api/events", "approval_app", collectorEvent, false},
		{"extra path segment", "GET", "/api/actors/act_fixture/extra", "reader", "", false},
		{"wrong method", "PUT", "/api/questions/evt_fixture", "approval_app", `{}`, false},
		{"batch", "POST", "/mcp", "assistant", `[{"jsonrpc":"2.0","method":"tools/list"},{"jsonrpc":"2.0","method":"ping"}]`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var req *http.Request
			if tc.body == "" {
				req = httptest.NewRequest(tc.method, tc.path, nil)
			} else {
				req = httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			}
			if tc.role != "" {
				req.Header.Set("Authorization", "Bearer fixture-"+tc.role)
			}
			auth := Bearers{"fixture-approval_app": "approval_app", "fixture-collector": "collector", "fixture-reader": "reader", "fixture-assistant": "assistant"}
			if err := checkSignalRequest(req, calls, auth); (err == nil) != tc.ok {
				t.Fatalf("unexpected inventory check result: %v", err)
			}
		})
	}
}

func TestFixtureProbeIsNotBeaconEgress(t *testing.T) {
	inventory := signalInventory(t)
	for _, tc := range []struct{ role, method, path, body string }{
		{"fixture_reader", "GET", "/api/me", ""},
		{"fixture_collector", "GET", "/api/me", ""},
		{"fixture_reader", "GET", "/api/threads?include=events,asks&subject=fixture:work", ""},
		{"fixture_reader", "GET", "/api/search?group=event&limit=100&q=event-key:fixture:1", ""},
		{"fixture_reader", "GET", "/api/events/evt_fixture", ""},
		{"fixture_reader", "GET", "/api/state?subject=fixture:work", ""},
		{"fixture_collector", "POST", "/api/events", `{"subject":"fixture:other","type":"fixture.other","key":"fixture:1"}`},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer fixture-token")
		auth := Bearer(tc.role, "fixture-token")
		if err := checkSignalRequest(req, inventory.FixtureCalls, auth); err != nil {
			t.Errorf("fixture operation %s %s: %v", tc.method, req.URL.Path, err)
		}
		if err := checkSignalRequest(req, inventory.Calls, auth); err == nil {
			t.Errorf("fixture operation %s %s matched Beacon's egress", tc.method, req.URL.Path)
		}
	}
}
