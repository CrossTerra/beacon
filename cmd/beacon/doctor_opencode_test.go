package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actionexec"
)

func openCodeTestDir(t *testing.T) string {
	t.Helper()
	// A shared temporary root is intentionally not a trusted executable ancestor.
	cwd, err := os.Getwd()
	must(t, err)
	cwd, err = filepath.EvalSymlinks(cwd)
	must(t, err)
	dir, err := os.MkdirTemp(cwd, ".opencode-fixture-")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func openCodeFixture(version string) string {
	return "#!/bin/sh\n[ \"$1\" = --version ] && [ \".\" -ef \"$HOME\" ] || exit 99\nprintf '%s\\n' 'opencode v" + version + "'\n"
}

func TestDoctorOpenCode(t *testing.T) {
	for _, tc := range []struct{ name, version, code, detail string }{
		{"missing configured path", "", "opencode_missing", "configured agent-run path"},
		{"older", "2.2.5", "opencode_unsupported", "older than the supported minimum"},
		{"unknown", "not-a-version", "opencode_version_unknown", "recognizable version"},
		{"current", actionexec.OpenCodeVersion, "", ""},
		{"newer", "2.2.10", "", ""},
		{"world-writable directory", actionexec.OpenCodeVersion, "opencode_unsafe", "is world-writable"},
		{"discovered link", actionexec.OpenCodeVersion, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, state := openCodeTestDir(t), previewTemp(t)
			path := filepath.Join(home, "bin", "opencode")
			must(t, os.Mkdir(filepath.Dir(path), 0o700))
			// Keep a supported copy on PATH to verify that an explicit missing
			// or unsafe selection never silently falls back to discovery.
			fallback := filepath.Join(home, "opencode")
			must(t, os.WriteFile(fallback, []byte(openCodeFixture(actionexec.OpenCodeVersion)), 0o700))
			t.Setenv("PATH", home)
			settings := fmt.Sprintf(`{"opencode":%q,"models":["test/model"],"checkouts":[{"name":"work","path":"/work"}]}`, path)
			if tc.name == "discovered link" {
				must(t, os.Symlink(fallback, path))
				t.Setenv("PATH", filepath.Dir(path))
				settings = `{"models":["test/model"],"checkouts":[{"name":"work","path":"/work"}]}`
			} else if tc.version != "" {
				must(t, os.WriteFile(path, []byte(openCodeFixture(tc.version)), 0o700))
			}
			if tc.name == "world-writable directory" {
				must(t, os.Chmod(filepath.Dir(path), 0o702))
			}
			must(t, os.WriteFile(filepath.Join(state, "agent-runs.json"), []byte(settings), 0o600))
			var r doctorReport
			r.inspectOpenCode(t.Context(), home, state)
			if !strings.Contains(r.human(), "terminal's PATH, which may differ from the service's") {
				t.Fatal("doctor did not explain the difference between terminal and service PATH")
			}
			if tc.code == "" {
				if len(r.Findings) != 0 {
					t.Fatal(r.Findings)
				}
			} else if len(r.Findings) != 1 || r.Findings[0].Code != tc.code || !strings.Contains(r.Findings[0].Fix, tc.detail) || !strings.Contains(r.Findings[0].Fix, openCodeSetup) {
				t.Fatalf("wanted %s, got %+v", tc.code, r.Findings)
			}
		})
	}
}

func TestOpenCodePreflightUnsafePathWarning(t *testing.T) {
	home := openCodeTestDir(t)
	t.Setenv("HOME", home)
	bin := filepath.Join(home, ".opencode", "bin")
	t.Setenv("PATH", bin)
	must(t, os.MkdirAll(bin, 0o700))
	must(t, os.WriteFile(filepath.Join(bin, "opencode"), []byte(openCodeFixture(actionexec.OpenCodeVersion)), 0o700))
	must(t, os.Chmod(bin, 0o702))
	// Test the warning with an explicit candidate: the host may have another
	// safe copy in a standard location, which discovery would prefer.
	_, problem := checkOpenCode(t.Context(), &actionexec.RunSettings{Opencode: filepath.Join(bin, "opencode"), OpenCodeExplicit: true}, home, bin)
	if !strings.Contains(problem, "is world-writable") || !strings.Contains(problem, "macOS admin-group directories may be group-writable") {
		t.Fatalf("wrong permission policy in warning: %s", problem)
	}
}

func TestOpenCodePreflightWarnsWithoutRefusing(t *testing.T) {
	home := openCodeTestDir(t)
	t.Setenv("HOME", home)
	t.Setenv("PATH", filepath.Join(home, ".opencode", "bin"))
	path := filepath.Join(os.Getenv("PATH"), "opencode")
	must(t, os.MkdirAll(filepath.Dir(path), 0o700))
	for _, version := range []string{"2.2.5", actionexec.OpenCodeVersion} {
		must(t, os.WriteFile(path, []byte(openCodeFixture(version)), 0o700))
		var stderr bytes.Buffer
		a := &app{stderr: &stderr}
		if status := a.main(t.Context(), []string{"check-opencode"}); status != 0 {
			t.Fatalf("preflight refused to continue: %s", &stderr)
		}
		if version == actionexec.OpenCodeVersion {
			if stderr.Len() != 0 {
				t.Fatalf("warned about supported OpenCode: %s", &stderr)
			}
		} else if strings.Count(stderr.String(), "\n") != 1 || !strings.Contains(stderr.String(), "OpenCode 2.2.5") || !strings.Contains(stderr.String(), openCodeSetup) {
			t.Fatalf("missing advisory instructions: %s", &stderr)
		}
	}
}
