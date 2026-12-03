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
		{"group writable directory", "2.2.6", "opencode_unsafe"},
		{"swapped executable", "2.2.6", "opencode_path_unusable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDoctorFixture(t)
			path := f.opencode
			t.Setenv("TMPDIR", f.home)
			if tc.version == "" {
				must(t, os.Remove(path))
			} else {
				f.write(path, openCodeFixture(tc.version), 0o700)
			}
			if tc.name == "configured path takes precedence" {
				f.write(filepath.Join(f.dir, "agent-runs.json"), fmt.Sprintf(`{"opencode":%q,"models":["test/model"],"checkouts":[{"name":"work","path":"/work"}]}`, filepath.Join(filepath.Dir(path), "missing")), 0o600)
			}
			if tc.name == "adopted version" {
				other := filepath.Join(filepath.Dir(path), "tools", "opencode")
				f.write(other, openCodeFixture(tc.version), 0o700)
				must(t, actionexec.RecordOpenCode(f.home, other))
				must(t, os.Remove(path))
			}
			if tc.name == "group writable directory" {
				must(t, os.Chmod(filepath.Dir(path), 0o770))
			}
			if tc.name == "swapped executable" {
				must(t, os.Rename(path, path+".old"))
				must(t, os.Symlink(path+".old", path))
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

func TestDoctorOpenCodeRecordAndLink(t *testing.T) {
	for _, mode := range []string{"corrupt record", "unreadable record", "record without run settings", "explicit override", "default link"} {
		t.Run(mode, func(t *testing.T) {
			home, state := openCodeTestDir(t), previewTemp(t)
			t.Setenv("HOME", home)
			path := actionexec.InstalledOpenCode(home)
			bin := filepath.Dir(path)
			must(t, os.MkdirAll(bin, 0o700))
			program := filepath.Join(home, "real-opencode")
			must(t, os.WriteFile(program, []byte(openCodeFixture(actionexec.OpenCodeVersion)), 0o700))
			record := filepath.Join(bin, ".beacon-opencode-path")
			want := "opencode_record_invalid"
			switch mode {
			case "unreadable record":
				must(t, os.WriteFile(record, []byte(program+"\n"), 0o600))
				must(t, os.Chmod(record, 0))
			case "default link":
				must(t, os.Symlink(program, path))
				want = "opencode_path_unusable"
			default:
				must(t, os.WriteFile(record, []byte("PRIVATE invalid record\n"), 0o600))
			}
			if mode != "record without run settings" {
				settings := `{"models":["test/model"],"checkouts":[{"name":"work","path":"/work"}]}`
				if mode == "explicit override" {
					settings = fmt.Sprintf(`{"opencode":%q,%s`, program, settings[1:])
					want = ""
				}
				must(t, os.WriteFile(filepath.Join(state, "agent-runs.json"), []byte(settings), 0o600))
			}
			var r doctorReport
			r.inspectOpenCode(t.Context(), home, state)
			if want == "" {
				if len(r.Findings) != 0 {
					t.Fatal(r.Findings)
				}
				return
			}
			if len(r.Findings) != 1 || r.Findings[0].Code != want {
				t.Fatalf("wanted %s, got %+v", want, r.Findings)
			}
			fix := r.Findings[0].Fix
			if !strings.Contains(fix, openCodeRetry) || strings.Contains(fix, "PRIVATE") || strings.Contains(fix, "world-writable") ||
				mode == "default link" && (!strings.Contains(fix, "symbolic link") || !strings.Contains(fix, "set opencode explicitly")) {
				t.Fatalf("wrong fix: %s", fix)
			}
		})
	}
}
