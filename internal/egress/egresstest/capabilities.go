package egresstest

import (
	"fmt"
	"slices"
	"testing"
)

type capability struct {
	Name, Description  string
	Calls, Features    []string
	RequiredForPairing *bool `json:"required_for_pairing"`
}

type capabilityContract struct {
	Capabilities []capability
}

func loadCapabilities(t testing.TB) []capability {
	t.Helper()
	var contract capabilityContract
	if err := loadContract("capabilities.json", &contract); err != nil {
		t.Fatal(err)
	}
	return contract.Capabilities
}

// fixtureCalls uses the same request matcher as the full inventory, but with
// only the calls named by the capabilities of the selected fixture features.
func fixtureCalls(t testing.TB, features []string) []signalCall {
	t.Helper()
	inventory := signalInventory(t).Calls
	if len(features) == 0 {
		return inventory
	}
	calls, err := featureCalls(inventory, loadCapabilities(t), features)
	if err != nil {
		t.Fatal(err)
	}
	return calls
}

func featureCalls(inventory []signalCall, capabilities []capability, features []string) ([]signalCall, error) {
	allowed := map[string]bool{}
	for _, feature := range features {
		found := false
		for _, cap := range capabilities {
			if slices.Contains(cap.Features, feature) {
				for _, name := range cap.Calls {
					allowed[name] = true
					found = true
				}
			}
		}
		if !found {
			return nil, fmt.Errorf("signal capability contract: no calls for feature %q", feature)
		}
	}
	var calls []signalCall
	for _, call := range inventory {
		if allowed[call.Name] {
			calls = append(calls, call)
			delete(allowed, call.Name)
		}
	}
	if len(allowed) != 0 {
		return nil, fmt.Errorf("signal capability contract: unknown calls for features %v", features)
	}
	return calls, nil
}
