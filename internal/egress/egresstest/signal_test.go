package egresstest

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSignalContractRejectsUnlistedRequests(t *testing.T) {
	calls := signalInventory(t)
	for _, tc := range []struct {
		name, method, path, role, body string
		ok                             bool
	}{
		{"selection", "POST", "/api/questions/evt_fixture", "approval_app", `{"answers":[{"selected":["Yes"]}],"assertion":{"at":"fixture"}}`, true},
		{"extra selection field", "POST", "/api/questions/evt_fixture", "approval_app", `{"answers":[{"selected":["Yes"],"header":"fixture"}]}`, false},
		{"dotted key is not a path", "POST", "/api/app-records", "approval_app", `{"sealed.level":"fixture"}`, false},
		{"bad query key", "GET", "/api/questions?text=true", "approval_app", "", false},
		{"wrong role", "GET", "/api/questions", "collector", "", false},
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
			if err := checkSignalRequest(req, calls, []string{tc.role}); (err == nil) != tc.ok {
				t.Fatalf("unexpected inventory check result: %v", err)
			}
		})
	}
}
