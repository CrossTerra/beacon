package main

import (
	"maps"
	"net/url"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/pairing"
)

func TestProtocolSignalRouteInventory(t *testing.T) {
	const origin = "https://signal.example.invalid"
	u, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	hosts := egress.List(u, nil)
	for _, describe := range []func(string) (egress.Host, error){approval.RecordEgress, approval.QuestionEgress,
		approval.PlaybookEgress, pairing.SignalPairingEgress, pairing.SignalVerificationEgress, actionexec.SignalMCPEgress} {
		host, err := describe(origin)
		if err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, host)
	}
	declared := map[string]bool{}
	for _, host := range egress.Sorted(hosts) {
		for _, route := range host.Routes {
			path, _, _ := strings.Cut(route, "?")
			declared[path] = true
		}
	}
	inContract := egresstest.SignalRoutes(t)
	if !maps.Equal(inContract, declared) {
		for route := range declared {
			if !inContract[route] {
				t.Errorf("declared but missing from inventory: %s", route)
			}
		}
		for route := range inContract {
			if !declared[route] {
				t.Errorf("in inventory but not declared: %s", route)
			}
		}
	}
}
