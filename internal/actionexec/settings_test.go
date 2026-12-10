package actionexec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestLoadWindowPreflightRetrySeconds(t *testing.T) {
	for value, want := range map[string]int{"": 300, "0": 0, "15": 15, "120": 120, "300": 300,
		"-1": -1, "14": -1, "301": -1, "null": -1, "30.5": -1, `"30"`: -1} {
		t.Run(value, func(t *testing.T) {
			dir := t.TempDir()
			contents := "{}"
			if value != "" {
				contents = fmt.Sprintf(`{"window_preflight_retry_seconds":%s}`, value)
			}
			requireOK(t, os.WriteFile(filepath.Join(dir, settingsName), []byte(contents), 0o600))
			s, err := LoadSettings(dir)
			if want < 0 {
				if !errors.Is(err, errSettings) {
					t.Fatalf("expected invalid settings: %v", err)
				}
			} else if err != nil || s.WindowPreflightRetrySeconds() != want {
				t.Fatalf("expected %d seconds; got %d (%v)", want, s.WindowPreflightRetrySeconds(), err)
			}
		})
	}
}

func TestLoadSignalRecordActions(t *testing.T) {
	for _, tc := range []struct {
		contents string
		want     []approval.Action
		invalid  bool
	}{
		{`{}`, nil, false},
		{`{"signal_record_actions":[]}`, nil, false},
		{`{"signal_record_actions":["gmail.send"]}`, []approval.Action{approval.GmailSend}, false},
		{`{"signal_record_actions":["github.pr.create","gmail.send"]}`, []approval.Action{approval.PRCreate, approval.GmailSend}, false},
		{`{"signal_record_actions":["github.pr.create","gmail.send","github.merge.when_ready"]}`, []approval.Action{approval.PRCreate, approval.GmailSend, approval.MergeWhenReadyRecords}, false},
		{`{"signal_record_actions":null}`, nil, true},
		{`{"signal_record_actions":"github.pr.create"}`, nil, true},
		{`{"signal_record_actions":[null]}`, nil, true},
		{`{"signal_record_actions":["github.merge"]}`, nil, true},
		{`{"signal_record_actions":["github.pr.create","github.pr.create"]}`, nil, true},
	} {
		t.Run(tc.contents, func(t *testing.T) {
			dir := t.TempDir()
			requireOK(t, os.WriteFile(filepath.Join(dir, settingsName), []byte(tc.contents), 0o600))
			s, err := LoadSettings(dir)
			if tc.invalid {
				if !errors.Is(err, errSettings) {
					t.Fatalf("want invalid settings, got %v", err)
				}
			} else if err != nil || !slices.Equal(s.SignalRecordActions, tc.want) {
				t.Fatalf("want %v, got %v (%v)", tc.want, s.SignalRecordActions, err)
			}
		})
	}
}

func TestLoadWindowStartsPerMinute(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  int
	}{
		{`{}`, 5},
		{`{"window_starts_per_minute":3}`, 3},
		{`{"window_starts_per_minute":1}`, 1},
		{`{"window_starts_per_minute":5}`, 5},
		{`{"window_starts_per_minute":0}`, 0},
		{`{"window_starts_per_minute":6}`, 0},
		{`{"window_starts_per_minute":null}`, 0},
		{`{"window_starts_per_minute":2.5}`, 0},
		{`{"window_starts_per_minute":"5"}`, 0},
	} {
		t.Run(tc.input, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, settingsName), []byte(tc.input), 0o600); err != nil {
				t.Fatal(err)
			}
			s, err := LoadSettings(dir)
			if tc.want == 0 {
				if err == nil {
					t.Fatal("invalid minute limit accepted")
				}
			} else if err != nil || s.WindowMinuteLimit() != tc.want {
				t.Fatalf("minute limit: got %d, %v; want %d", s.WindowMinuteLimit(), err, tc.want)
			}
		})
	}
}

func TestLoadWindowStartsPerHour(t *testing.T) {
	for _, tc := range []struct {
		name, contents string
		want           int // zero means invalid
	}{
		{"no file", "", 100},
		{"omitted", `{}`, 100},
		{"configured", `{"window_starts_per_hour":125}`, 125},
		{"minimum", `{"window_starts_per_hour":1}`, 1},
		{"maximum", `{"window_starts_per_hour":200}`, 200},
		{"negative", `{"window_starts_per_hour":-1}`, 0},
		{"zero", `{"window_starts_per_hour":0}`, 0},
		{"above maximum", `{"window_starts_per_hour":201}`, 0},
		{"null", `{"window_starts_per_hour":null}`, 0},
		{"string", `{"window_starts_per_hour":"100"}`, 0},
		{"fraction", `{"window_starts_per_hour":1.5}`, 0},
		{"duplicate", `{"window_starts_per_hour":1,"window_starts_per_hour":2}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.contents != "" {
				if err := os.WriteFile(filepath.Join(dir, settingsName), []byte(tc.contents), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s, err := LoadSettings(dir)
			if tc.want == 0 {
				if !errors.Is(err, errSettings) {
					t.Fatalf("want invalid settings, got %v", err)
				}
			} else if n := s.WindowHourlyLimit(); err != nil || n != tc.want {
				t.Fatalf("want cap %d, got %d (%v)", tc.want, n, err)
			}
		})
	}
}

func TestSaveLegacySignalPreservesOptionalWindowLimit(t *testing.T) {
	for _, tc := range []struct {
		name, contents string
		limit          int64 // zero means absent
	}{
		{"omitted", `{"github":{"origin":"https://api.github.com","user_id":1}}`, 0},
		{"explicit default", `{"window_starts_per_hour":100}`, 100},
		{"override", `{"window_starts_per_hour":125}`, 125},
		{"isolated workflow problem", `{"window_starts_per_hour":125,"github":{"origin":"https://api.github.com","user_id":1,"workflow_dispatch":{"broken":true}}}`, 125},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o700); err != nil { // State directories are owner-only; t.TempDir follows the umask.
				t.Fatal(err)
			}
			path := filepath.Join(dir, settingsName)
			if err := os.WriteFile(path, []byte(tc.contents), 0o600); err != nil {
				t.Fatal(err)
			}
			instance, err := approval.LockInstance(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := approval.CloseInstance(dir, instance); err != nil {
				t.Fatal(err)
			}
			lock, err := approval.LockOffline(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			_, digest, err := LegacySignalSnapshot(dir)
			if err != nil {
				t.Fatal(err)
			}
			next := SignalSettings{Origin: "https://signal.fixture.test", Actor: "act_01m6a6ft00e40r2081040g2082",
				Person: "act_01m6a6ft00e40r2081040g2081", Handle: "fixture"}
			if err := SaveLegacySignal(lock, digest, next); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			saved, err := approval.ParseObject(b)
			if err != nil || saved["signal"] == nil {
				t.Fatalf("Signal settings were not saved: %v", err)
			}
			if v, present := saved["window_starts_per_hour"]; present != (tc.limit != 0) || present && v != tc.limit {
				t.Fatalf("rewritten cap: got %v (present: %v), want %d (0 means absent)", v, present, tc.limit)
			}
			if tc.name == "isolated workflow problem" {
				github, _ := saved["github"].(approval.Object)
				workflow, _ := github["workflow_dispatch"].(approval.Object)
				if workflow["broken"] != true || ReadProviderConfig(path).Status != "invalid" {
					t.Fatal("pairing silently repaired or removed the isolated workflow section")
				}
			}
		})
	}
}
