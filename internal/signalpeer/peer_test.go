package signalpeer

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/contracts"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/statefile"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func allCapabilities(t *testing.T) SignalCapabilities {
	t.Helper()
	c, err := ParseCapabilities([]byte(egresstest.CapabilitiesReply(t)))
	must(t, err)
	return c
}

func TestCapabilityFeaturesRequireAllOrDeclaredAlternatives(t *testing.T) {
	for _, tc := range []struct {
		feature string
		names   []string
		missing string
	}{
		{"question_answer", []string{"questions.answer"}, "questions.inbox"},
		{"question_answer", []string{"questions.inbox"}, "questions.answer"},
		{"question_answer", []string{"questions.inbox", "questions.answer"}, ""},
		{"session_playbook", []string{"assistant.mcp", "session.personal_reads"}, "playbook.release_read"},
		{"session_playbook", []string{"assistant.mcp", "playbook.release_read"}, ""},
		{"session_personal_reads", []string{"assistant.mcp", "session.personal_reads"}, ""},
		{"send_lease", []string{"collector.events"}, ""},
		{"send_lease", []string{"collector.leases"}, ""},
		{"send_lease", nil, "collector.events"},
		{"collector_leases", []string{"collector.events"}, "collector.leases"},
		{"merge_when_ready_records", []string{"records.merge_when_ready"}, "app_records"},
		{"merge_when_ready_records", []string{"app_records"}, "records.merge_when_ready"},
		{"merge_when_ready_records", []string{"app_records", "records.merge_when_ready"}, ""},
		{"review_loop_records", []string{"app_records"}, "records.review_loop"},
		{"review_loop_records", []string{"app_records", "records.review_loop"}, ""},
	} {
		c := SignalCapabilities{Status: SignalCapabilitiesKnown, Contracts: &PeerContracts{Formats: []int{peerFormat}}, Names: tc.names}
		if got := c.MissingFor(tc.feature); got != tc.missing {
			t.Errorf("%s with %v: missing %q, want %q", tc.feature, tc.names, got, tc.missing)
		}
		if tc.missing == "" {
			for _, gap := range c.Missing() {
				if slices.Contains(gap.Features, tc.feature) {
					t.Errorf("%s shown unavailable with %v", tc.feature, tc.names)
				}
			}
			c.Contracts.Formats = []int{peerFormat + 1}
			if c.MissingFor(tc.feature) == "" {
				t.Errorf("%s available with incompatible format", tc.feature)
			}
		}
	}
}

func TestRetiredCapabilityLeavesNoGap(t *testing.T) {
	for _, name := range gaplessCapabilities {
		if !slices.ContainsFunc(peerVocabulary, func(c contracts.Capability) bool { return c.Name == name }) {
			t.Fatalf("retired or unused capability %q is not in the format-%d vocabulary", name, peerFormat)
		}
	}
	c, err := ParseCapabilities([]byte(egresstest.CapabilitiesReply(t, gaplessCapabilities...)))
	must(t, err)
	if !c.Compatible() || slices.ContainsFunc(gaplessCapabilities, c.Has) {
		t.Fatalf("fixture reply was not a compatible list without retired or unused capabilities: %+v", c)
	}
	if gaps := c.Missing(); len(gaps) != 0 {
		t.Fatalf("a server missing only retired or unused capabilities reported gaps: %+v", gaps)
	}
	for _, cap := range peerVocabulary {
		for _, feature := range cap.Features {
			// An unwired capability leaves no gap but still gates its feature.
			want := ""
			if feature == "review_loop_records" {
				want = "records.review_loop"
			}
			if name := c.MissingFor(feature); name != want {
				t.Errorf("%s without retired, unused or unwired capabilities: missing %q, want %q", feature, name, want)
			}
		}
	}
	c.Names = slices.DeleteFunc(c.Names, func(name string) bool { return name == "system.status" })
	if gaps := c.Missing(); len(gaps) != 1 || gaps[0].Name != "system.status" {
		t.Fatalf("an active capability gap was hidden: %+v", gaps)
	}
}

func TestRecordCompatibilityByFormat(t *testing.T) {
	for _, tc := range []struct {
		formats              []int
		compatible, deferred bool
	}{
		{[]int{1}, true, false},
		{[]int{2}, true, true},
		{[]int{peerFormat + 1, 1}, true, false},
		{[]int{peerFormat + 1, 2}, true, true},
		{[]int{0, peerFormat + 1}, false, false},
		{nil, false, false},
	} {
		c := SignalCapabilities{Status: SignalCapabilitiesKnown, Contracts: &PeerContracts{Formats: tc.formats},
			Names: []string{"app_records", "records.merge_when_ready"}}
		if c.Compatible() != tc.compatible || (c.MissingFor("app_records") == "") != tc.compatible ||
			(c.MissingFor("merge_when_ready_records") == "") != tc.deferred {
			t.Errorf("formats %v: want compatibility %t and deferred records support %t", tc.formats, tc.compatible, tc.deferred)
		}
	}
}

func TestPeerFormatRangeIncludesIntermediateFormats(t *testing.T) {
	// An intermediate format stays usable after Beacon advances its format.
	review := SignalCapabilities{Status: SignalCapabilitiesKnown, Names: []string{"app_records", "records.review_loop"}}
	for formats, missing := range map[int]string{1: "records.review_loop", 2: "records.review_loop", 3: ""} {
		review.Contracts = &PeerContracts{Formats: []int{formats}}
		if got := review.MissingFor("review_loop_records"); got != missing {
			t.Errorf("format %d: review loop records missing %q, want %q", formats, got, missing)
		}
	}
	p := &PeerContracts{Formats: []int{3}}
	if !p.supportsFormat(1, 4) || !p.supportsFormat(2, 4) || p.supportsFormat(1, 2) {
		t.Fatal("format 3 must be supported with a current format of 4 but not 2")
	}
}

func TestCachedPeerObservesAtomicReplacement(t *testing.T) {
	dir := t.TempDir()
	const origin = "https://signal.fixture.test"
	const person = "act_01m6a6ft00e40r2082080g2081"
	gate := CachedRecordedCapabilities(dir, origin, person)
	if !gate().Unknown() {
		t.Fatal("absent file was not unknown")
	}
	c := allCapabilities(t)
	entry := SignalPeerEntry{CheckedAt: time.Now(), Beacon: NewBeaconBuild("dev", ""), SignalCapabilities: c}
	must(t, SaveSignalPeer(dir, origin, person, entry))
	if err := gate.Require("collect_events"); err != nil || gate().Unknown() {
		t.Fatal("new observation not loaded")
	}
	entry.Names = []string{}
	must(t, SaveSignalPeer(dir, origin, person, entry))
	if got := gate().MissingFor("collect_events"); got != "collector.events" {
		t.Fatalf("replacement left a stale list: %q", got)
	}
	must(t, os.Remove(filepath.Join(dir, signalPeerFile)))
	if !gate().Unknown() {
		t.Fatal("removed record stayed cached")
	}
}

func TestPeerPreservesListWhenFeatureLabelsChange(t *testing.T) {
	dir := t.TempDir()
	const origin, person = "https://signal.fixture.test", "act_01m6a6ft00e40r2082080g2081"
	c, err := ParseCapabilities(fmt.Appendf(nil, wirePeer, `["collector.events","collector.restrictions"]`))
	must(t, err)
	entry := SignalPeerEntry{CheckedAt: time.Now(), Beacon: NewBeaconBuild("dev", ""), SignalCapabilities: c, Missing: []CapabilityGap{{"collector.sealed_events", []string{"personal_events"}}}}
	raw, err := json.Marshal(SignalPeer{Origin: origin, Person: person, SignalPeerEntry: entry})
	must(t, err)
	must(t, statefile.WritePrivate(filepath.Join(dir, signalPeerFile), raw))
	p, err := LoadSignalPeer(dir, origin, person)
	must(t, err)
	if p == nil || p.Unknown() || p.MissingFor("personal_events") != "" || p.MissingFor("sealed_events") != "collector.sealed_events" {
		t.Fatalf("updated feature labels lost the usable observation: %+v", p)
	}
}

const wirePeer = `{"signal":{"version":"0.1.0","commit":null},"contracts":{"formats":[1],"beacon":{"commit":"0123456789abcdef"}},"capabilities":%s}`

func TestHostileSignalCapabilities(t *testing.T) {
	for _, list := range []string{`null`, `{"pairing.v2":true}`, `["pairing.v2","pairing.v2"]`, `["foreign","foreign"]`, `["pairing.v2\u000a"]`, `["` + strings.Repeat("a", 65) + `"]`, `[` + strings.Repeat(`"a",`, 64) + `"b"]`} {
		got, err := ParseCapabilities(fmt.Appendf(nil, wirePeer, list))
		if !errors.Is(err, ErrCapabilitiesInvalid) || got.Status != SignalCapabilitiesInvalid || !got.Unknown() || got.Has("pairing.v2") || len(got.Missing()) != 0 {
			t.Fatalf("malformed list either escaped validation or looked like an empty advertisement: %s", list)
		}
	}
	for _, body := range []string{
		strings.Replace(fmt.Sprintf(wirePeer, `["pairing.v2"]`), `"commit":null`, `"commit":"sig_fixture_secret"`, 1),
		strings.Replace(fmt.Sprintf(wirePeer, `["pairing.v2"]`), `"capabilities":`, `"capabilities":[],"capabilities":`, 1),
	} {
		if _, err := ParseCapabilities([]byte(body)); err == nil {
			t.Fatal("accepted forged metadata")
		}
	}
	c, err := ParseCapabilities(fmt.Appendf(nil, wirePeer, `["future.name","pairing.v2"]`))
	if err != nil || len(c.Names) != 1 || c.Names[0] != "pairing.v2" || c.MissingFor("playbook_inbox") != "playbook.owner_queue" {
		t.Fatalf("bad projection: %+v (%v)", c, err)
	}
}

func TestSignalPeerBindingAndHistory(t *testing.T) {
	const origin = "https://signal.example.test"
	const person = "act_01m6a6ft00e40r2081040g2081"
	dir := t.TempDir()
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	c, err := ParseCapabilities(fmt.Appendf(nil, wirePeer, `["playbook.owner_queue"]`))
	if err != nil {
		t.Fatal(err)
	}
	next := SignalPeerEntry{CheckedAt: now, Beacon: NewBeaconBuild("dev", ""), SignalCapabilities: c}
	for i := range 24 {
		next.Signal = &ServerBuild{Version: fmt.Sprintf("0.1.%d", i)}
		next.CheckedAt = now.Add(time.Duration(i) * time.Hour)
		if err := SaveSignalPeer(dir, origin, person, next); err != nil {
			t.Fatal(err)
		}
	}
	next.CheckedAt = next.CheckedAt.Add(time.Hour)
	if err := SaveSignalPeer(dir, origin, person, next); err != nil {
		t.Fatal(err)
	}
	p, err := LoadSignalPeer(dir, origin, person)
	if err != nil || p == nil || !p.CheckedAt.Equal(next.CheckedAt) || len(p.Previous) != 19 || p.Previous[0].Signal.Version != "0.1.22" || p.Previous[18].Signal.Version != "0.1.4" {
		t.Fatalf("wrong history: %+v (%v)", p, err)
	}
	for _, bind := range [][2]string{{origin, "other"}, {"https://other.example.test", person}} {
		if p, err := LoadSignalPeer(dir, bind[0], bind[1]); err != nil || p != nil {
			t.Fatalf("wrong binding returned history: %+v (%v)", p, err)
		}
	}
	info, err := os.Lstat(filepath.Join(dir, signalPeerFile))
	if err != nil || info.Mode() != 0600 {
		t.Fatalf("not a private record: %v", err)
	}
}
