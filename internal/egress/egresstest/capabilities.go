package egresstest

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/CrossTerra/beacon/contracts"
)

// CapabilitiesReply is the public wire shape with all decided names except omit.
func CapabilitiesReply(t testing.TB, omit ...string) string {
	t.Helper()
	names := []string{}
	for _, c := range loadCapabilities(t) {
		if !slices.Contains(omit, c.Name) {
			names = append(names, c.Name)
		}
	}
	b, err := json.Marshal(names)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`{"signal":{"version":"0.1.0","commit":null},"contracts":{"formats":[%d],"beacon":{"commit":"0123456789abcdef"}},"capabilities":%s}`, contracts.Format(), b)
}

type capability struct {
	Name, Description  string
	Calls, Features    []string
	RequiredForPairing *bool `json:"required_for_pairing"`
}

type capabilityContract struct {
	DiscoveryCall string   `json:"discovery_call"`
	AnyOfFeatures []string `json:"any_of_features"`
	Capabilities  []capability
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
func (i callInventory) fixtureCalls(t testing.TB, features []string) []signalCall {
	t.Helper()
	if len(features) == 0 {
		return i.Calls
	}
	var contract capabilityContract
	if err := loadContract("capabilities.json", &contract); err != nil {
		t.Fatal(err)
	}
	caps := contract.Capabilities
	// Discovery is bootstrap traffic, not a name the server must advertise.
	caps = append(caps, capability{Calls: []string{contract.DiscoveryCall}, Features: []string{"pairing", "capability_discovery"}})
	calls, err := featureCalls(i.Calls, caps, features)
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
				found = true
				for _, name := range cap.Calls {
					allowed[name] = true
				}
			}
		}
		if !found {
			return nil, fmt.Errorf("signal capability contract: unknown feature %q", feature)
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
