package approval

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const wirePeer = `{"signal":{"version":"0.1.0","commit":null},"contracts":{"formats":[1],"beacon":{"commit":"0123456789abcdef"}},"capabilities":%s}`

func TestHostileSignalCapabilities(t *testing.T) {
	for _, list := range []string{`null`, `{"pairing.v2":true}`, `["pairing.v2","pairing.v2"]`, `["foreign","foreign"]`, `["pairing.v2\u000a"]`, `["` + strings.Repeat("a", 65) + `"]`, `[` + strings.Repeat(`"a",`, 64) + `"b"]`} {
		got, err := parseSignalCapabilities(fmt.Appendf(nil, wirePeer, list))
		if err == nil || got.Unknown() || got.Has("pairing.v2") {
			t.Fatalf("invalid list did not fail closed: %s", list)
		}
	}
	for _, body := range []string{
		strings.Replace(fmt.Sprintf(wirePeer, `["pairing.v2"]`), `"commit":null`, `"commit":"sig_fixture_secret"`, 1),
		strings.Replace(fmt.Sprintf(wirePeer, `["pairing.v2"]`), `"capabilities":`, `"capabilities":[],"capabilities":`, 1),
	} {
		if _, err := parseSignalCapabilities([]byte(body)); err == nil {
			t.Fatal("accepted forged metadata")
		}
	}
	c, err := parseSignalCapabilities(fmt.Appendf(nil, wirePeer, `["future.name","pairing.v2"]`))
	if err != nil || len(c.Names) != 1 || c.Names[0] != "pairing.v2" || c.MissingFor("playbook_inbox") != "playbook.owner_queue" {
		t.Fatalf("bad projection: %+v (%v)", c, err)
	}
}

func TestSignalPeerBindingAndHistory(t *testing.T) {
	const origin = "https://signal.example.test"
	const person = "act_01m6a6ft00e40r2081040g2081"
	dir := t.TempDir()
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	c, err := parseSignalCapabilities(fmt.Appendf(nil, wirePeer, `["playbook.owner_queue"]`))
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
