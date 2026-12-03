package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actionexec"
)

func TestDoctorOpenCode(t *testing.T) {
	for _, tc := range []struct{ name, version, code string }{
		{"missing", "", "opencode_missing"},
		{"older", "2.2.5", "opencode_unsupported"},
		{"unknown", "not-a-version", "opencode_version_unknown"},
		{"current", "2.2.6", ""},
		{"newer", "2.2.10", ""},
		{"configured path takes precedence", "2.2.6", "opencode_path_unusable"},
		{"adopted version", "2.2.6", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDoctorFixture(t)
			path := actionexec.InstalledOpenCode(f.home)
			t.Setenv("TMPDIR", f.home)
			if tc.version == "" {
				must(t, os.Remove(path))
			} else {
				f.write(path, openCodeFixture(tc.version), 0o700)
			}
			if tc.code == "opencode_path_unusable" {
				f.write(filepath.Join(f.dir, "agent-runs.json"), fmt.Sprintf(`{"opencode":%q,"models":["test/model"],"checkouts":[{"name":"work","path":"/work"}]}`, filepath.Join(f.home, "missing")), 0o600)
			}
			if tc.name == "adopted version" {
				other := filepath.Join(f.home, "tools", "opencode")
				f.write(other, openCodeFixture(tc.version), 0o700)
				must(t, actionexec.RecordOpenCode(f.home, other))
				must(t, os.Remove(path))
			}
			var r doctorReport
			r.inspectOpenCode(t.Context(), f.home, f.dir)
			if tc.code == "" {
				if len(r.Findings) != 0 {
					t.Fatal(r.Findings)
				}
			} else if len(r.Findings) != 1 || r.Findings[0].Code != tc.code || !strings.Contains(r.Findings[0].Fix, "scripts/install-release.sh") {
				t.Fatalf("wanted %s, got %+v", tc.code, r.Findings)
			}
		})
	}
}
