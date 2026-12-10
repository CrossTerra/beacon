package service

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/source"
	"golang.org/x/sys/unix"
)

func TestRotateAppendDescriptor(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, StdoutName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(bytesRepeat('a', 100)); err != nil {
		t.Fatal(err)
	}
	if err := Rotate(path, 50); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(path + ".1")
	if err != nil || string(backup) != string(bytesRepeat('a', 100)) {
		t.Fatalf("backup %q err %v", backup, err)
	}
	if _, err := f.Write([]byte("next")); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "next" {
		t.Fatalf("after truncate, append wrote %q", got)
	}
	info, err := os.Stat(path + ".1")
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode %v err %v", info, err)
	}
	if err := Rotate(path, 50); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatal(err)
	}
}

func TestRotateSkipsSmallAndHuge(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "small.log")
	if err := os.WriteFile(path, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Rotate(path, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
		t.Fatal("small file was rotated")
	}
	if err := Rotate(filepath.Join(dir, "missing.log"), 1); err != nil {
		t.Fatal(err)
	}
}

func TestPassRoundTrip(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 11, 10, 15, 4, 5, 0, time.UTC)
	in := Pass{At: at, Outcome: "ok", Lease: LeaseHeld, Holder: "0123456789abcdef"}
	if err := WritePass(dir, in); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, PassName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v err %v", info, err)
	}
	got, err := ReadPass(dir)
	if err != nil || !got.At.Equal(at) || got.Outcome != "ok" || got.Lease != LeaseHeld || got.Holder != in.Holder {
		t.Fatalf("%+v %v", got, err)
	}
	if err := WritePass(dir, Pass{At: at, Outcome: "ok\nkey", Lease: LeaseHeld, Holder: in.Holder}); err == nil {
		t.Fatal("outcome with a newline was written")
	}
	if err := os.WriteFile(filepath.Join(dir, PassName), []byte("{\"at\":\"2026-11-10T15:04:05Z\",\"outcome\":\"ok\\nfixture:chat:1\",\"lease\":\"held\",\"holder\":\"not-an-id\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPass(dir); err != ErrPass || strings.Contains(err.Error(), "fixture") {
		t.Fatalf("err %v", err)
	}
}

func TestFormatPass(t *testing.T) {
	at := time.Date(2026, 11, 10, 15, 4, 5, 0, time.UTC)
	got := FormatPass(Pass{At: at, Outcome: "ok", Lease: LeaseHeld, Holder: "0123456789abcdef"}, nil)
	want := "last_pass: 2026-11-10T15:04:05Z\noutcome: ok\nlease: held\nholder: 0123456789abcdef\nheld: unknown\n"
	if got != want {
		t.Fatalf("%q", got)
	}
	other := FormatPass(Pass{At: at, Outcome: "ok", Lease: LeaseOther}, nil)
	if !strings.Contains(other, "holder: another instance\n") || strings.Contains(other, "0123456789abcdef") {
		t.Fatalf("%s", other)
	}
	bad := FormatPass(Pass{}, ErrPass)
	if strings.Contains(bad, "fixture") || !strings.Contains(bad, "last_pass: unreadable\n") {
		t.Fatalf("%s", bad)
	}
	none := FormatPass(Pass{}, os.ErrNotExist)
	if !strings.Contains(none, "last_pass: none\n") {
		t.Fatalf("%s", none)
	}
}

func TestBackoff(t *testing.T) {
	poll := time.Minute
	if Backoff(poll, 1) != poll || Backoff(poll, 2) != 2*poll || Backoff(poll, 3) != 4*poll {
		t.Fatalf("backoff %s %s %s", Backoff(poll, 1), Backoff(poll, 2), Backoff(poll, 3))
	}
	if Backoff(poll, 20) != BackoffCap || Backoff(0, 1) != time.Minute {
		t.Fatalf("cap %s default %s", Backoff(poll, 20), Backoff(0, 1))
	}
	if NextFailures(Pass{}, false) != 1 || NextFailures(Pass{Outcome: "ok"}, true) != 1 || NextFailures(Pass{Outcome: "unauthorized", Failures: 3}, true) != 4 {
		t.Fatal("streak")
	}
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestPassHealthFields(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 11, 10, 15, 4, 5, 0, time.UTC)
	until := at.Add(45 * time.Minute)
	p := Pass{At: at, Outcome: "ok", Lease: LeaseHeld, Holder: "0123456789abcdef", LeaseUntil: &until, SendReason: "unavailable"}
	if err := WritePass(dir, p); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPass(dir)
	if err != nil || got.LeaseUntil == nil || !got.LeaseUntil.Equal(until) || got.SendReason != "unavailable" {
		t.Fatalf("%v %+v", err, got)
	}
	for _, bad := range []Pass{
		{At: at, Outcome: "ok", Lease: LeaseOther, LeaseUntil: &until},
		{At: at, Outcome: "ok", LeaseReason: "Signal said no"},
		{At: at, Outcome: "ok", SendReason: "x\ny"},
	} {
		if err := WritePass(dir, bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestPassHeldCounts(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 11, 10, 15, 4, 5, 0, time.UTC)
	counts := []HeldCount{
		{Source: "calendar", Reason: WithheldBindingMissing, Items: 1},
		{Source: "drive", Reason: WithheldUnrestricted, Items: 2},
		{Source: "github", Reason: HeldRule, Items: 3},
		{Source: "gmail", Reason: HeldBodyNeedsSeal, Items: 4},
		{Source: "gmail", Reason: WithheldUnconfirmed, Items: 5},
		{Source: "slack", Reason: HeldSensitiveShared, Items: 6},
		{Source: "slack", Reason: HeldUnlabelled, Items: 7},
	}
	held := NewHeld(counts)
	if held == nil || held.Items != 28 {
		t.Fatalf("held = %+v", held)
	}
	if err := WritePass(dir, Pass{At: at, Outcome: "ok", Held: held}); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPass(dir)
	if err != nil || got.Held == nil || got.Held.Items != 28 || len(got.Held.By) != 7 {
		t.Fatalf("%v %+v", err, got.Held)
	}
	out := FormatPass(got, nil)
	for _, line := range []string{"held: 28, not sent", "held: slack unlabelled 7\n", "held: calendar binding_missing 1\n", "held: drive prefix_unrestricted 2\n",
		"held: github hold 3\n", "held: gmail body_needs_seal 4\n", "held: gmail prefix_unconfirmed 5\n", "held: slack sensitive_shared 6\n"} {
		if !strings.Contains(out, line) {
			t.Fatalf("missing %q in %s", line, out)
		}
	}
	if out := FormatPass(Pass{At: at, Outcome: "ok", Held: &Held{By: []HeldCount{}}}, nil); !strings.Contains(out, "held: 0\n") {
		t.Fatalf("empty queue: %s", out)
	}
	// Pairs a record cannot carry stay in the total; the breakdown is marked incomplete instead of dropped.
	many := make([]HeldCount, MaxHeldCounts+1)
	for i := range many {
		many[i] = HeldCount{Source: fmt.Sprintf("source_%02d", i), Reason: HeldRule, Items: 2}
	}
	for _, tc := range []struct {
		counts []HeldCount
		total  int
		listed int
	}{
		{many, 2 * (MaxHeldCounts + 1), MaxHeldCounts},
		{[]HeldCount{{Source: "gmail", Reason: "Budget review", Items: 3}, {Source: "gmail", Reason: HeldRule, Items: 1}}, 4, 1},
		{[]HeldCount{{Source: "Gmail!", Reason: HeldRule, Items: 3}}, 3, 0},
	} {
		h := NewHeld(tc.counts)
		if h == nil || !h.Incomplete || h.Items != tc.total || len(h.By) != tc.listed {
			t.Fatalf("incomplete summary for %d pairs: %+v", len(tc.counts), h)
		}
		if err := WritePass(dir, Pass{At: at, Outcome: "ok", Held: h}); err != nil {
			t.Fatal(err)
		}
		got, err := ReadPass(dir)
		if err != nil || got.Held.Items != tc.total || !got.Held.Incomplete {
			t.Fatalf("%v %+v", err, got.Held)
		}
		if out := FormatPass(got, nil); !strings.Contains(out, fmt.Sprintf("held: %d, not sent", tc.total)) || !strings.Contains(out, "held: breakdown incomplete") {
			t.Fatalf("%s", out)
		}
	}
	if h := NewHeld([]HeldCount{{Source: "gmail", Reason: HeldRule, Items: 0}}); h.Items != 0 || h.Incomplete || len(h.By) != 0 {
		t.Fatalf("an empty count: %+v", h)
	}
	if err := WritePass(dir, Pass{At: at, Outcome: "ok", Held: &Held{Items: 1, By: []HeldCount{{Source: "gmail", Reason: HeldRule, Items: 1}}, Incomplete: true}}); err == nil {
		t.Fatal("wrote an incomplete summary that lists every item")
	}
	// A record whose total disagrees with its rows is unreadable, not a smaller count.
	if err := WritePass(dir, Pass{At: at, Outcome: "ok", Held: &Held{Items: 1, By: []HeldCount{}}}); err == nil {
		t.Fatal("wrote an inconsistent held count")
	}
}

func TestPassWithheld(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 11, 10, 15, 4, 5, 0, time.UTC)
	p := Pass{At: at, Outcome: "ok", Withheld: []Withheld{
		{Source: "gmail", Prefix: "gmail:*", Reason: WithheldUnrestricted},
		{Source: "drive", Prefix: "drive:*", Reason: WithheldUnknown},
		{Source: "calendar", Prefix: "calendar:*", Reason: WithheldBindingMissing},
	}}
	if err := WritePass(dir, p); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPass(dir)
	if err != nil || len(got.Withheld) != 3 {
		t.Fatalf("%v %+v", err, got)
	}
	out := FormatPass(got, nil)
	if !strings.Contains(out, "withheld: gmail gmail:* prefix_unrestricted\n") || !strings.Contains(out, "withheld: drive drive:* restrictions_unknown\n") ||
		!strings.Contains(out, "withheld: calendar calendar:* binding_missing\n") {
		t.Fatalf("%s", out)
	}
	for _, bad := range []Withheld{
		{Source: "gmail", Prefix: "gmail:*", Reason: "Budget review"},
		{Source: "gmail", Prefix: "gmail:winton thread", Reason: WithheldUnknown},
		{Source: "Gmail!", Prefix: "gmail:*", Reason: WithheldUnknown},
	} {
		if err := WritePass(dir, Pass{At: at, Outcome: "ok", Withheld: []Withheld{bad}}); err == nil {
			t.Errorf("wrote %+v", bad)
		}
	}
}

// Every reader of pass.json (status, the collector's carry-forward, now.beacon and Needs you) goes through
// ReadPass, which takes only a private regular file.
func TestReadPassOnlyReadsAPrivateRegularFile(t *testing.T) {
	at := time.Date(2026, 11, 10, 15, 4, 5, 0, time.UTC)
	elsewhere := t.TempDir()
	if err := WritePass(elsewhere, Pass{At: at, Outcome: "ok", Held: NewHeld([]HeldCount{{Source: "gmail", Reason: HeldRule, Items: 2}})}); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(elsewhere, PassName)
	for name, place := range map[string]func(string) error{
		"symlink":   func(path string) error { return os.Symlink(source, path) },
		"hard link": func(path string) error { return os.Link(source, path) },
		"FIFO":      func(path string) error { return unix.Mkfifo(path, 0o600) },
		"shared file": func(path string) error {
			b, err := os.ReadFile(source)
			if err == nil {
				err = os.WriteFile(path, b, 0o600)
			}
			if err == nil {
				err = os.Chmod(path, 0o644)
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := place(filepath.Join(dir, PassName)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { _, err := ReadPass(dir); done <- err }()
			select {
			case err := <-done:
				if err != ErrPass {
					t.Fatalf("read a %s as a pass record: %v", name, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("reading a %s blocked", name)
			}
		})
	}
	if got, err := ReadPass(elsewhere); err != nil || got.Held == nil || got.Held.Items != 2 {
		t.Fatalf("private record: %v %+v", err, got)
	}
}

// Every personal prefix the collector produces (source.PersonalStem plus "*") round-trips through a pass record.
func TestPassWithheldKeepsEveryPersonalPrefix(t *testing.T) {
	at := time.Date(2026, 11, 10, 15, 4, 5, 0, time.UTC)
	for _, stem := range source.PersonalStems {
		t.Run(stem, func(t *testing.T) {
			dir := t.TempDir()
			row := Withheld{Source: "fixture", Prefix: stem + "*", Reason: WithheldUnconfirmed}
			rows, omitted := NewWithheld([]Withheld{row})
			if len(rows) != 1 || len(omitted) != 0 {
				t.Fatalf("%s row dropped: %v %v", stem, rows, omitted)
			}
			if err := WritePass(dir, Pass{At: at, Outcome: "ok", Withheld: rows}); err != nil {
				t.Fatal(err)
			}
			got, err := ReadPass(dir)
			if err != nil || len(got.Withheld) != 1 || got.Withheld[0] != row {
				t.Fatalf("%v %+v", err, got.Withheld)
			}
		})
	}
	for _, prefix := range []string{"slack:*", "gmail:winton:*", "github:*", "slack:dm"} {
		if rows, omitted := NewWithheld([]Withheld{{Source: "x", Prefix: prefix, Reason: WithheldUnconfirmed}}); len(rows) != 0 || len(omitted) != 1 {
			t.Errorf("accepted non-personal prefix %q", prefix)
		}
	}
}

// A digest key for a name a record cannot carry can never equal a configured source's literal name.
func TestWithheldKeyKeepsDigestsApartFromNames(t *testing.T) {
	long := strings.Repeat("s", 80)
	sum := sha256.Sum256([]byte(long))
	lookalike := "h_" + hex.EncodeToString(sum[:8])
	if WithheldKey(lookalike) != lookalike {
		t.Fatalf("a valid source name was not kept literally: %q", WithheldKey(lookalike))
	}
	key := WithheldKey(long)
	if key == lookalike || key == WithheldKey(lookalike) || sourcePattern.MatchString(key) {
		t.Fatalf("digest key %q can collide with a source name", key)
	}
	dir := t.TempDir()
	at := time.Date(2026, 11, 10, 15, 4, 5, 0, time.UTC)
	if err := WritePass(dir, Pass{At: at, Outcome: "ok", WithheldOmitted: []string{key, lookalike}}); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadPass(dir); err != nil || len(got.WithheldOmitted) != 2 || got.WithheldOmitted[0] != key {
		t.Fatalf("%v %+v", err, got.WithheldOmitted)
	}
}
