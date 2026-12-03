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
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
)

func openCodeFixture(version string) string {
	return "#!/bin/sh\n[ \"$1\" = --version ] && [ -z \"${BEACON_FIXTURE_SECRET:-}\" ] && [ \".\" -ef \"$HOME\" ] || exit 99\nprintf '%s\\n' 'opencode v" + version + "'\n"
}

type openCodeDownloadFixture func(*http.Request) (*http.Response, error)

func (fn openCodeDownloadFixture) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func openCodeTestDir(t *testing.T) string {
	t.Helper()
	// /tmp is intentionally not a trusted executable ancestor. Keep these
	// binaries in a private fixture under the checkout and clean it up afterward.
	cwd, err := os.Getwd()
	must(t, err)
	cwd, err = filepath.EvalSymlinks(cwd)
	must(t, err)
	dir, err := os.MkdirTemp(cwd, ".opencode-fixture-")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func openCodeTestArchive(t *testing.T, isZip bool, name, binary string) []byte {
	t.Helper()
	var data bytes.Buffer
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
		{name: "older symlink", external: "2.2.5", fetch: "ok", want: "Replaced the older OpenCode symlink"},
		{name: "prerelease", managed: "2.2.6-rc.1", fetch: "ok", want: "Installed OpenCode 2.2.6"},
		{name: "current", managed: "2.2.6", want: "already supported; left unchanged"},
		{name: "newer", external: "2.2.10", want: "newer than 2.2.6; left unchanged"},
		{name: "adopted symlink", external: "2.2.10", want: "newer than 2.2.6; left unchanged"},
		{name: "configured newer", explicit: "3.0.0", want: "newer than 2.2.6; left unchanged"},
		{name: "configured older", explicit: "1.2.3", fetch: "ok", want: "Agent runs still point to"},
		{name: "unsafe configured path", explicit: "3.0.0", fetch: "ok", want: "is group- or world-writable"},
		{name: "repair invalid record", managed: "2.2.6", want: "already supported; left unchanged"},
		{name: "offline", managed: "2.1.0", fetch: "offline", want: "Beacon will still install. When online, retry:"},
		{name: "checksum mismatch", managed: "2.2.5", fetch: "mismatch", want: "SHA-256 mismatch"},
		{name: "unexpected member", fetch: "layout", want: "expected a single regular opencode member", zipped: true},
		{name: "unrecognized", managed: "unrecognized", want: "refusing to replace the unrecognized entry"},
		{name: "disallowed redirect", fetch: "redirect", want: "Beacon will still install. When online, retry:"},
		{name: "group writable destination", want: "~/.local/bin and its ancestors must be real directories"},
		{name: "symlink destination", want: "~/.local/bin and its ancestors must be real directories"},
		{name: "version probe deadline", fetch: "timeout", want: "OpenCode --version: context deadline exceeded"},
		{name: "publish failure", fetch: "publish", want: "publish OpenCode executable:"},
		{name: "rename failure", managed: "2.2.5", fetch: "rename", want: "publish OpenCode executable:"},
		{name: "stage failure", fetch: "stage", want: "stage OpenCode binary:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (tc.fetch == "stage" || tc.fetch == "rename") && os.Geteuid() == 0 {
				t.Skip("root can write in a read-only directory")
			}
			home, state := openCodeTestDir(t), previewTemp(t)
			t.Setenv("HOME", home)
			t.Setenv("TMPDIR", home)
			t.Setenv("BEACON_FIXTURE_SECRET", "do not pass this to the child")
			target := actionexec.InstalledOpenCode(home)
			external := filepath.Join(home, "external", "opencode")
			explicit := filepath.Join(home, "owner", "opencode")
			must(t, os.MkdirAll(filepath.Dir(target), 0o700))
			pathDir := filepath.Dir(external)
			switch tc.name {
			case "older symlink":
				must(t, os.Symlink(external, target))
			case "adopted symlink":
				pathDir = filepath.Join(home, "alias")
				must(t, os.Mkdir(pathDir, 0o700))
				must(t, os.Symlink(external, filepath.Join(pathDir, "opencode")))
			case "group writable destination":
				must(t, os.Chmod(filepath.Dir(target), 0o770))
			case "symlink destination":
				must(t, os.Rename(filepath.Dir(target), filepath.Join(home, "real-bin")))
				must(t, os.Symlink(filepath.Join(home, "real-bin"), filepath.Dir(target)))
			}
			for path, version := range map[string]string{target: tc.managed, external: tc.external, explicit: tc.explicit} {
				if version != "" {
					must(t, os.MkdirAll(filepath.Dir(path), 0o700))
					must(t, os.WriteFile(path, []byte(openCodeFixture(version)), 0o755))
				}
			}
			switch tc.name {
			case "unsafe configured path":
				must(t, os.Chmod(filepath.Dir(explicit), 0o770))
			case "repair invalid record":
				must(t, os.WriteFile(filepath.Join(filepath.Dir(target), ".beacon-opencode-path"), []byte("broken record\n"), 0o600))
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
			ctx := t.Context()
			binary := openCodeFixture(actionexec.OpenCodeVersion)
			if tc.fetch == "timeout" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Second)
				defer cancel()
				binary = "#!/bin/sh\nexec /bin/sleep 60\n"
			}
			if tc.fetch == "rename" {
				quoted := "'" + strings.ReplaceAll(filepath.Dir(target), "'", "'\\''") + "'"
				binary += "/bin/chmod 500 " + quoted + "\n"
			}
			archive := openCodeTestArchive(t, tc.zipped, member, binary)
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
				if tc.fetch == "publish" {
					// A competing install wins the name after our first absence check.
					must(t, os.Mkdir(target, 0o700))
				}
				if tc.fetch == "stage" {
					must(t, os.Chmod(filepath.Dir(target), 0o500))
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
			})
			err := installOpenCode(ctx, &out, home, state, pathDir, asset, fixture)
			if tc.fetch == "stage" || tc.fetch == "rename" {
				must(t, os.Chmod(filepath.Dir(target), 0o700))
			}
			if tc.fetch == "mismatch" {
				if !errors.Is(err, errOpenCodeChecksum) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("install error = %v", err)
				}
			} else if err != nil || !strings.Contains(out.String(), tc.want) || !strings.Contains(out.String(), openCodeSignIn) {
				t.Fatalf("install error = %v, output = %q", err, &out)
			}
			if strings.Contains(out.String(), "Beacon will still install") && !strings.Contains(out.String(), openCodeRetry) {
				t.Fatalf("warning did not give the retry command: %q", &out)
			}
			if tc.name == "unsafe configured path" && !strings.Contains(out.String(), fmt.Sprintf("Skipping unsafe OpenCode path %q", explicit)) {
				t.Fatalf("warning did not identify the unsafe OpenCode path: %q", &out)
			}
			files, err := filepath.Glob(filepath.Join(filepath.Dir(target), ".beacon-opencode-*"))
			must(t, err)
			for _, path := range files {
				if tc.fetch == "rename" {
					// Cleanup could not unlink the stage while the directory was read-only.
					must(t, os.Remove(path))
					continue
				}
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
			} else if _, err := os.Lstat(target); tc.fetch != "publish" && !errors.Is(err, os.ErrNotExist) {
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
			} else if tc.external != "" && tc.fetch != "ok" {
				wantPath = external
			}
			if tc.name == "adopted symlink" {
				alias := filepath.Join(pathDir, "opencode")
				must(t, os.Remove(alias))
				must(t, os.Symlink("/does-not-exist", alias))
			}
			if tc.name == "older symlink" {
				info, err := os.Lstat(target)
				must(t, err)
				b, err := os.ReadFile(external)
				must(t, err)
				if !info.Mode().IsRegular() || string(b) != openCodeFixture(tc.external) {
					t.Fatal("installer did not safely replace just the old link")
				}
			}
			got, err := actionexec.ReadRunSettings(state)
			must(t, err)
			if !got.OpenCodeExplicit {
				got.Opencode, err = actionexec.DefaultOpenCode(home)
				must(t, err)
			}
			if got.Opencode != wantPath {
				t.Fatalf("agent run path = %q, want %q", got.Opencode, wantPath)
			}
		})
	}
}

func TestInstallOpenCodeManagedLinks(t *testing.T) {
	for _, mode := range []string{"broken", "target appeared", "checksum mismatch", "link to existing file", "directory", "link loop"} {
		t.Run(mode, func(t *testing.T) {
			home, state := openCodeTestDir(t), previewTemp(t)
			target := actionexec.InstalledOpenCode(home)
			bin := filepath.Dir(target)
			must(t, os.MkdirAll(bin, 0o700))
			linkTarget := filepath.Join(bin, "other")
			const other = "not OpenCode"
			if mode == "directory" {
				must(t, os.Mkdir(target, 0o700))
			} else if mode == "link loop" {
				must(t, os.Symlink("opencode", target))
			} else {
				must(t, os.Symlink("other", target))
			}
			if mode == "link to existing file" {
				must(t, os.WriteFile(linkTarget, []byte(other), 0o700))
			}
			asset := openCodeAssets["linux/amd64"]
			archive := openCodeTestArchive(t, false, "opencode", openCodeFixture(actionexec.OpenCodeVersion))
			asset.sha = fmt.Sprintf("%x", sha256.Sum256(archive))
			var out bytes.Buffer
			calls := 0
			err := installOpenCode(t.Context(), &out, home, state, "", asset, openCodeDownloadFixture(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.String() != asset.url() {
					t.Fatal(r.URL)
				}
				body := archive
				switch mode {
				case "broken":
				case "target appeared":
					must(t, os.WriteFile(linkTarget, []byte(other), 0o700))
				case "checksum mismatch":
					body = []byte("bad archive")
				default:
					t.Fatalf("download for unrecognized %s", mode)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
			}))
			if mode == "checksum mismatch" {
				if !errors.Is(err, errOpenCodeChecksum) || calls != 1 {
					t.Fatalf("error=%v; downloads=%d", err, calls)
				}
			} else {
				must(t, err)
			}
			switch mode {
			case "broken":
				v, err := actionexec.ProbeOpenCode(t.Context(), target)
				must(t, err) // requires a real executable, not a symlink
				if v.Version != actionexec.OpenCodeVersion || calls != 1 || !strings.Contains(out.String(), "replaced a broken link") {
					t.Fatalf("version=%q; downloads=%d; output=%s", v.Version, calls, &out)
				}
			case "target appeared":
				if calls != 1 || !strings.Contains(out.String(), "destination changed during the download; nothing replaced") {
					t.Fatalf("downloads=%d; output=%s", calls, &out)
				}
			case "checksum mismatch":
			default:
				if calls != 0 || !strings.Contains(out.String(), fmt.Sprintf("Move %q out of the way yourself", target)) || !strings.Contains(out.String(), openCodeRetry) {
					t.Fatalf("downloads=%d; output=%s", calls, &out)
				}
			}
			switch mode {
			case "broken":
			case "directory":
				info, err := os.Lstat(target)
				must(t, err)
				if !info.IsDir() {
					t.Fatal("unrecognized directory was replaced")
				}
			default:
				got, err := os.Readlink(target)
				must(t, err)
				want := "other"
				if mode == "link loop" {
					want = "opencode"
				}
				if got != want {
					t.Fatalf("link changed to %q", got)
				}
			}
			if mode == "target appeared" || mode == "link to existing file" {
				got, err := os.ReadFile(linkTarget)
				must(t, err)
				if string(got) != other {
					t.Fatal("link target was modified")
				}
			} else if _, err := os.Lstat(linkTarget); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("link target unexpectedly created: %v", err)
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
