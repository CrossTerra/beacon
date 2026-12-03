package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actionexec"
)

func openCodeFixture(version string) string {
	return "#!/bin/sh\n[ \"$1\" = --version ] && [ -z \"${BEACON_FIXTURE_SECRET:-}\" ] && [ \".\" -ef \"$HOME\" ] || exit 99\nprintf '%s\\n' 'opencode v" + version + "'\n"
}

type openCodeDownloadFixture func(*http.Request) (*http.Response, error)

func (fn openCodeDownloadFixture) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func openCodeTestArchive(t *testing.T, isZip bool, name string) []byte {
	t.Helper()
	var data bytes.Buffer
	binary := openCodeFixture(actionexec.OpenCodeVersion)
	if isZip {
		w := zip.NewWriter(&data)
		f, err := w.Create(name)
		must(t, err)
		_, err = io.WriteString(f, binary)
		must(t, err)
		must(t, w.Close())
	} else {
		gz := gzip.NewWriter(&data)
		w := tar.NewWriter(gz)
		must(t, w.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(binary))}))
		_, err := io.WriteString(w, binary)
		must(t, err)
		must(t, w.Close())
		must(t, gz.Close())
	}
	return data.Bytes()
}

func TestInstallOpenCode(t *testing.T) {
	for _, tc := range []struct {
		name, managed, external, explicit, fetch, want string
		zipped                                         bool
	}{
		{name: "missing", fetch: "ok", want: "Installed OpenCode 2.2.6", zipped: true},
		{name: "older", managed: "2.2.5", fetch: "ok", want: "Installed OpenCode 2.2.6"},
		{name: "prerelease", managed: "2.2.6-rc.1", fetch: "ok", want: "Installed OpenCode 2.2.6"},
		{name: "current", managed: "2.2.6", want: "already supported; left unchanged"},
		{name: "newer", external: "2.2.10", want: "newer than 2.2.6; left unchanged"},
		{name: "configured newer", explicit: "3.0.0", want: "newer than 2.2.6; left unchanged"},
		{name: "configured older", explicit: "1.2.3", fetch: "ok", want: "Agent runs still point to"},
		{name: "offline", managed: "2.1.0", fetch: "offline", want: "Beacon will still install. When online, retry:"},
		{name: "checksum mismatch", managed: "2.2.5", fetch: "mismatch", want: "SHA-256 mismatch"},
		{name: "unexpected member", fetch: "layout", want: "expected a single regular opencode member", zipped: true},
		{name: "unrecognized", managed: "unrecognized", want: "refusing to replace the unrecognized entry"},
		{name: "disallowed redirect", fetch: "redirect", want: "Beacon will still install. When online, retry:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, state := t.TempDir(), t.TempDir()
			home, err := filepath.EvalSymlinks(home) // Version fixtures compare the process's physical cwd.
			must(t, err)
			t.Setenv("HOME", home)
			t.Setenv("TMPDIR", home)
			t.Setenv("BEACON_FIXTURE_SECRET", "do not pass this to the child")
			target := actionexec.InstalledOpenCode(home)
			external := filepath.Join(home, "external", "opencode")
			explicit := filepath.Join(home, "owner", "opencode")
			must(t, os.MkdirAll(filepath.Dir(target), 0o700))
			for path, version := range map[string]string{target: tc.managed, external: tc.external, explicit: tc.explicit} {
				if version != "" {
					must(t, os.MkdirAll(filepath.Dir(path), 0o700))
					must(t, os.WriteFile(path, []byte(openCodeFixture(version)), 0o755))
				}
			}
			settingsPath := filepath.Join(state, "agent-runs.json")
			settings := `{"models":["fixture/model"],"checkouts":[{"name":"test","path":"/checkout"}]}`
			if tc.explicit != "" {
				settings = fmt.Sprintf(`{"opencode":%q,%s`, explicit, settings[1:])
			}
			must(t, os.WriteFile(settingsPath, []byte(settings), 0o600))
			asset := openCodeAssets["linux/amd64"]
			if tc.zipped {
				asset = openCodeAssets["darwin/arm64"]
			}
			member := "opencode"
			if tc.fetch == "layout" {
				member = "not-opencode"
			}
			archive := openCodeTestArchive(t, tc.zipped, member)
			asset.sha = fmt.Sprintf("%x", sha256.Sum256(archive))
			var out bytes.Buffer
			calls := 0
			fixture := openCodeDownloadFixture(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != "GET" || r.Header.Get("Authorization") != "" || calls > 2 {
					t.Fatalf("unexpected download: %s %s", r.Method, r.URL)
				}
				if calls == 1 {
					if r.URL.String() != asset.url() || tc.fetch == "" {
						t.Fatal("unexpected download", r.URL)
					}
					if tc.fetch == "offline" {
						return nil, errors.New("fixture offline")
					}
					location := "https://" + openCodeAssetHost + "/fixture"
					if tc.fetch == "redirect" {
						location = "https://unknown.example.test/fixture"
					}
					return &http.Response{StatusCode: 302, Header: http.Header{"Location": {location}}, Body: http.NoBody}, nil
				}
				if r.URL.Host != openCodeAssetHost {
					t.Fatal("unexpected redirect", r.URL)
				}
				body := archive
				if tc.fetch == "mismatch" {
					body = []byte("corrupt fixture")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
			})
			err = installOpenCode(t.Context(), &out, home, state, filepath.Dir(external), asset, fixture)
			if tc.fetch == "mismatch" || tc.fetch == "layout" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("install error = %v", err)
				}
			} else if err != nil || !strings.Contains(out.String(), tc.want) || !strings.Contains(out.String(), openCodeSignIn) {
				t.Fatalf("install error = %v, output = %q", err, &out)
			}
			files, err := filepath.Glob(filepath.Join(filepath.Dir(target), ".beacon-opencode-*"))
			must(t, err)
			for _, path := range files {
				if filepath.Base(path) != ".beacon-opencode-path" {
					t.Fatalf("left stage %s", path)
				}
			}
			if tc.fetch == "ok" {
				got, err := actionexec.ProbeOpenCode(t.Context(), target)
				must(t, err)
				if got.Version != actionexec.OpenCodeVersion || calls != 2 {
					t.Fatalf("published version %q, downloads %d", got.Version, calls)
				}
				out.Reset()
				must(t, installOpenCode(t.Context(), &out, home, state, "", asset, openCodeDownloadFixture(func(*http.Request) (*http.Response, error) {
					t.Fatal("idempotent install downloaded again")
					return nil, nil
				})))
				if !strings.Contains(out.String(), "already supported; left unchanged") {
					t.Fatal(&out)
				}
			} else if tc.managed != "" {
				b, err := os.ReadFile(target)
				must(t, err)
				if string(b) != openCodeFixture(tc.managed) {
					t.Fatal("original OpenCode was changed")
				}
			} else if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unexpected installation at the managed path", err)
			}
			b, err := os.ReadFile(settingsPath)
			must(t, err)
			if string(b) != settings {
				t.Fatal("owner's settings were edited")
			}
			wantPath := target
			if tc.explicit != "" {
				wantPath = explicit
			} else if tc.external != "" {
				wantPath = external
			}
			got, err := actionexec.LoadRunSettings(state)
			must(t, err)
			if got.Opencode != wantPath {
				t.Fatalf("agent run path = %q, want %q", got.Opencode, wantPath)
			}
		})
	}
}

func TestInstallOpenCodeEgress(t *testing.T) {
	var stdout, stderr bytes.Buffer
	a := &app{stdout: &stdout, stderr: &stderr}
	if a.main(context.Background(), []string{"egress", "--install-opencode"}) != 0 || stderr.Len() != 0 ||
		!strings.Contains(stdout.String(), openCodeReleaseHost+":443 ") || !strings.Contains(stdout.String(), openCodeAssetHost+":443 ") {
		t.Fatalf("OpenCode egress stdout=%q stderr=%q", &stdout, &stderr)
	}
}
