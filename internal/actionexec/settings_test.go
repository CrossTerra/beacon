package actionexec

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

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
			} else if err != nil || s.WindowStartsPerHour != tc.want {
				t.Fatalf("want cap %d, got %d (%v)", tc.want, s.WindowStartsPerHour, err)
			}
		})
	}
}
