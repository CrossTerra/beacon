package main

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/attention"
	"github.com/CrossTerra/beacon/internal/contracttest"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

func TestProtocolSignalRouteInventory(t *testing.T) {
	const origin = "https://signal.example.invalid"
	u, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	hosts := egress.List(u, nil)
	for _, describe := range []func(string) (egress.Host, error){approval.RecordEgress, approval.QuestionEgress,
		approval.PlaybookEgress, actionexec.SignalPairingEgress, actionexec.SignalVerificationEgress, actionexec.SignalMCPEgress, attention.Egress} {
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

func TestProtocolPlaybookSlotVectors(t *testing.T) {
	var rows []approval.Object
	for _, slot := range []struct {
		name            string
		encoded, rawMax int
	}{{"session core", playbookCoreSlot, playbookCoreBytes}, {"routine text", routineLimit - 512, routineLimit}} {
		for _, tc := range []struct {
			name, unit string
			repeat     int
		}{
			{"empty", "", 0},
			{"literal and escaped text", "<>&\u2028\u2029\u202e\u200b😀\n\t\x01", 1},
			{"raw cap", "abc", 2800},
			{"JSON cap", "<>&\n", 2800},
			{"UTF-8 boundary", "😀ε", 2800},
		} {
			text := strings.Repeat(tc.unit, tc.repeat)
			served := sessionEncodedPrefix(text, slot.encoded, slot.rawMax)
			if len(served) > slot.rawMax || sessionSize(served) > slot.encoded || !utf8.ValidString(served) {
				t.Fatalf("%s: served invalid prefix", slot.name)
			}
			rows = append(rows, approval.Object{"name": slot.name + ": " + tc.name,
				"input": approval.Object{"slot": slot.name, "unit": tc.unit, "repeat": tc.repeat},
				"expected": approval.Object{"encoded_limit": slot.encoded, "raw_limit": slot.rawMax, "input_bytes": len(text),
					"input_json_bytes": sessionSize(text), "served_bytes": len(served), "served_json_bytes": sessionSize(served),
					"served_text_sha256": fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(served))), "truncated": text != served}})
		}
	}
	contracttest.Check(t, "../../contracts/playbook-slot-bytes.json", rows)
}
