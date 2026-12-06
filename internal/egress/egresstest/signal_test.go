package egresstest

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/egress"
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

func TestSignalContractChecksFixedMCPTools(t *testing.T) {
	calls := signalInventory(t).Calls
	auth := Bearer("assistant", "fixture-assistant")
	routine := `{"jsonrpc":"2.0","id":"beacon-start-get_routine","method":"tools/call","params":{"name":"get_routine","arguments":{"name":"find-work","release":0}}}`
	status := `{"jsonrpc":"2.0","id":"beacon-start-get_system_status","method":"tools/call","params":{"name":"get_system_status","arguments":{}}}`
	search := `{"jsonrpc":"2.0","id":"beacon-start-search","method":"tools/call","params":{"name":"search","arguments":{"q":"is:open to:@fixture","viewer":"@fixture","group":"event","limit":10,"text":false}}}`
	for _, tc := range []struct {
		name, body string
		ok         bool
	}{
		{"routine without role", routine, true},
		{"routine with role", strings.Replace(routine, `"release":0`, `"release":0,"role_release":2`, 1), true},
		{"routine missing pin", strings.Replace(routine, `,"release":0`, "", 1), false},
		{"routine fractional pin", strings.Replace(routine, `"release":0`, `"release":0.5`, 1), false},
		{"routine null role", strings.Replace(routine, `"release":0`, `"release":0,"role_release":null`, 1), false},
		{"routine path", strings.Replace(routine, `"find-work"`, `"../find-work"`, 1), false},
		{"status no arguments", status, true},
		{"status missing arguments object", strings.Replace(status, `,"arguments":{}`, "", 1), false},
		{"status with person", strings.Replace(status, `"arguments":{}`, `"arguments":{"person":"@other"}`, 1), false},
		{"status wrong ID", strings.Replace(status, "beacon-start-get_system_status", "beacon-start-get_playbook", 1), false},
		{"status undeclared tool", strings.ReplaceAll(status, "get_system_status", "not_in_inventory"), false},
		{"status in batch", "[" + status + "]", false},
		{"bound search", search, true},
		{"search mismatched selector", strings.Replace(search, `"viewer":"@fixture"`, `"viewer":"@other"`, 1), false},
		{"search forwarded without fixed selector", strings.ReplaceAll(strings.Replace(search, `"viewer":"@fixture"`, `"viewer":"@other"`, 1), "beacon-start-search", "app-request"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/mcp", strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer fixture-assistant")
			if err := checkSignalRequest(req, calls, auth); (err == nil) != tc.ok {
				t.Fatalf("unexpected inventory check result: %v", err)
			}
		})
	}
}

type checkedRoundTrip func(*http.Request) (*http.Response, error)

func (f checkedRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSignalCheckerRequiresBuildUserAgent(t *testing.T) {
	checker, err := NewSignalChecker()
	if err != nil {
		t.Fatal(err)
	}
	const token = "fixture-assistant"
	if err := checker.Register("assistant", token); err != nil {
		t.Fatal(err)
	}
	const body = `{"jsonrpc":"2.0","id":"beacon-start-get_system_status","method":"tools/call","params":{"name":"get_system_status","arguments":{}}}`
	want := buildinfo.UserAgent(buildinfo.Assistant)
	for _, tc := range []struct {
		name   string
		values []string
		ok     bool
	}{
		{"current build and role", []string{want}, true},
		{"missing", nil, false},
		{"empty", []string{""}, false},
		{"legacy", []string{"beacon-mcp"}, false},
		{"wrong role", []string{buildinfo.UserAgent(buildinfo.App)}, false},
		{"wrong build", []string{strings.Replace(want, "beacon-mcp/", "beacon-mcp/other-", 1)}, false},
		{"duplicate", []string{want, want}, false},
		{"unexpected text", []string{"do-not-echo-this"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/mcp", strings.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+token)
			for _, value := range tc.values {
				r.Header.Add("User-Agent", value)
			}
			err := checker.Check(r)
			if (err == nil) != tc.ok || err != nil && !strings.Contains(err.Error(), "User-Agent") {
				t.Fatalf("unexpected check result: %v", err)
			}
			if err != nil && (strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "do-not-echo-this")) {
				t.Fatal("checker exposed request header contents")
			}
		})
	}
}

func TestSignalFixtureProbeDoesNotRequireBeaconUserAgent(t *testing.T) {
	next := checkedRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.UserAgent() != "" {
			t.Fatal("checker changed probe's User-Agent")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	probe := SignalFixtureProbeTransport(t, Bearer("fixture_reader", "fixture-reader"), next)
	r := httptest.NewRequest("GET", "/api/me", nil)
	r.Header.Set("Authorization", "Bearer fixture-reader")
	res, err := probe.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
}

func TestGuardChecksFixtureWireWithoutChangingRequest(t *testing.T) {
	checker, err := NewSignalChecker()
	if err != nil {
		t.Fatal(err)
	}
	if err := checker.Register("approval_app", ApprovalAppToken); err != nil {
		t.Fatal(err)
	}
	if err := checker.Register("collector", ApprovalAppToken); err == nil {
		t.Fatal("registered one bearer for two fixture roles")
	}
	const body = `{"answers":[{"selected":["Plain"]}],"via":"approval_app"}`
	const path = "/api/questions/evt_fixture"
	checks, sent := 0, 0
	ctx := egress.WithRequestCheck(t.Context(), func(r *http.Request) error {
		checks++
		if err := checker.Check(r); err != nil {
			return err
		}
		r.Header.Set("Authorization", "Bearer changed")
		r.Header.Set("User-Agent", "changed")
		r.URL.Path = "/elsewhere"
		r.Body = io.NopCloser(strings.NewReader(`{}`))
		return nil
	})
	guard := egress.Guard([]string{"127.0.0.1:1"}, checkedRoundTrip(func(r *http.Request) (*http.Response, error) {
		sent++
		defer r.Body.Close()
		data, err := io.ReadAll(r.Body)
		if err != nil || string(data) != body || r.GetBody != nil || r.URL.Path != path || r.Header.Get("Authorization") != "Bearer "+ApprovalAppToken ||
			r.UserAgent() != buildinfo.UserAgent(buildinfo.App) {
			t.Error("checking a request changed the actual wire request or replay policy")
		}
		return &http.Response{StatusCode: 201, Body: http.NoBody}, nil
	}))
	for _, tc := range []struct{ address, token string }{{"127.0.0.1:1", ApprovalAppToken}, {"127.0.0.1:1", "unregistered"}, {"127.0.0.1:2", ApprovalAppToken}} {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+tc.address+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.GetBody = nil // A one-shot claim must stay one-shot.
		r.Header.Set("Authorization", "Bearer "+tc.token)
		r.Header.Set("User-Agent", buildinfo.UserAgent(buildinfo.App))
		res, err := guard.RoundTrip(r)
		switch {
		case tc.address == "127.0.0.1:2":
			var denied *egress.DeniedError
			if !errors.As(err, &denied) {
				t.Fatalf("host is not checked first: %v", err)
			}
		case tc.token == "unregistered":
			if err == nil {
				t.Fatal("unregistered bearer passed the request check")
			}
		default:
			if err != nil || res.StatusCode != http.StatusCreated {
				t.Fatalf("valid request did not reach the transport: %v", err)
			}
			res.Body.Close()
		}
	}
	if checks != 2 || sent != 1 {
		t.Fatalf("checks=%d sent=%d, want 2 checks and 1 send", checks, sent)
	}
}
