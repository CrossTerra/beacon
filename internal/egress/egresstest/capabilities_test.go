package egresstest

import (
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestSignalCapabilityContract(t *testing.T) {
	pattern := regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)
	inventory := map[string]bool{}
	for _, call := range signalInventory(t).Calls {
		if call.Name == "" || inventory[call.Name] {
			t.Fatalf("missing or duplicate production call name: %q", call.Name)
		}
		inventory[call.Name] = true
	}
	names, covered := map[string]bool{}, map[string]bool{}
	for _, cap := range loadCapabilities(t) {
		if !pattern.MatchString(cap.Name) || names[cap.Name] || strings.TrimSpace(cap.Description) == "" || cap.RequiredForPairing == nil {
			t.Fatalf("invalid capability entry: %q", cap.Name)
		}
		names[cap.Name] = true
		if len(cap.Features) == 0 || cap.Calls == nil || len(cap.Calls) == 0 && cap.Name != "system.status" {
			t.Errorf("%s: missing features or calls", cap.Name)
		}
		if *cap.RequiredForPairing != slices.Contains(cap.Features, "pairing") {
			t.Errorf("%s: required_for_pairing disagrees with features", cap.Name)
		}
		for i, feature := range cap.Features {
			if feature == "" || slices.Contains(cap.Features[:i], feature) {
				t.Errorf("%s: empty or duplicate feature %q", cap.Name, feature)
			}
		}
		for i, call := range cap.Calls {
			if !inventory[call] || slices.Contains(cap.Calls[:i], call) {
				t.Errorf("%s: unknown or duplicate production call %q", cap.Name, call)
			}
			covered[call] = true
		}
	}
	for call := range inventory {
		if !covered[call] {
			t.Errorf("production call %q has no capability", call)
		}
	}
}

func TestSignalFeatureRejectsOtherInventoriedCalls(t *testing.T) {
	const token = "fixture"
	const role = "approval_app"
	calls := fixtureCalls(t, []string{"playbook_inbox"})
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/api/queue?person=act_fixture&limit=1&text=false", true},
		{"/api/queue?limit=1&text=false", false}, // Same route and role, but the legacy question selector.
		{"/api/questions", false},
	} {
		r := httptest.NewRequest("GET", tc.path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		if err := checkSignalRequest(r, signalInventory(t).Calls, Bearer(role, token)); err != nil {
			t.Fatalf("case is not in the general inventory: %v", err)
		}
		if err := checkSignalRequest(r, calls, Bearer(role, token)); (err == nil) != tc.want {
			t.Errorf("feature check for %s: %v, want accepted = %t", tc.path, err, tc.want)
		}
	}
}
