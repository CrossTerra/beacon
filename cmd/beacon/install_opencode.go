package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

const (
	openCodeReleaseHost = "github.com"
	openCodeAssetHost   = "release-assets.githubusercontent.com"
	openCodeAssetLimit  = 512 << 20
	openCodeSignIn      = "Sign OpenCode in to your model provider before running agents"
	openCodeRetry       = "Rerun your trusted Beacon installer (scripts/install-release.sh or scripts/install.sh; if you used a maintainer's one-line installer, rerun that line)."
)

type openCodeAsset struct{ name, sha string }

// SHA-256 pins from the immutable anomalyco/opencode v2.2.6 release's SHA256SUMS.
// Use the x86-64 baseline builds to cover older Intel/AMD processors as well.
var openCodeAssets = map[string]openCodeAsset{
	"darwin/arm64": {"opencode-darwin-arm64.zip", "15491608f6b0bc4debe5eac35eab629a2b07ea9a1fbac68ad53bcea59fcc4b45"},
	"darwin/amd64": {"opencode-darwin-x64-baseline.zip", "6db2362690c2cf1fcebd165cc6ab303adcc2023e6d78e179563d94339c81bcaf"},
	"linux/arm64":  {"opencode-linux-arm64.tar.gz", "f2d27600c367e45057d6a16f6a5c2aa8d77b41a9b10d4bc3d849c2f88870e944"},
	"linux/amd64":  {"opencode-linux-x64-baseline.tar.gz", "08bb21d6326ce740d91cce7ebe88a6536933f6e1e30353b91a06b01f25da306c"},
}

func openCodeInstallHosts() []egress.Host {
	return []egress.Host{
		{Address: openCodeReleaseHost + ":443", Purpose: "OpenCode pinned release download (installer only)"},
		{Address: openCodeAssetHost + ":443", Purpose: "OpenCode release asset CDN (installer only)"},
	}
}

func (a *app) cmdInstallOpenCode(ctx context.Context, args []string) error {
	home, err := os.UserHomeDir()
	if len(args) != 1 || !filepath.IsAbs(args[0]) || err != nil || !actionexec.ValidOpenCodePath(home) || os.Geteuid() == 0 {
		return errors.New("OpenCode install requires the Beacon installer, a login user's HOME and an absolute state directory")
	}
	asset, ok := openCodeAssets[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		return errors.New("no pinned OpenCode release asset for this platform")
	}
	return installOpenCode(ctx, a.stdout, home, args[0], os.Getenv("PATH"), asset, &http.Transport{DisableCompression: true})
}

func installOpenCode(ctx context.Context, out io.Writer, home, state, pathEnv string, asset openCodeAsset, transport http.RoundTripper) error {
	target := actionexec.InstalledOpenCode(home)
	before, targetErr := os.Lstat(target)
	beforeFile, _ := os.Stat(target)
	// Do not replace user-selected paths. Only publish the downloaded binary at Beacon's
	// standard location, and only replace an existing entry there if it was verified older.
	var runs *actionexec.RunSettings
	_, settingsErr := approval.CheckPrivate(state, os.ModeDir|0o700)
	if settingsErr == nil {
		runs, settingsErr = actionexec.LoadRunSettings(state)
	} else if errors.Is(settingsErr, os.ErrNotExist) {
		settingsErr = nil
	}
	defaultPath, _ := actionexec.DefaultOpenCode(home)
	var explicit string
	if runs != nil && runs.OpenCodeExplicit {
		explicit = runs.Opencode
	}
	paths := []string{explicit, defaultPath, target, filepath.Join(home, ".opencode/bin/opencode")}
	for _, dir := range filepath.SplitList(pathEnv) {
		if filepath.IsAbs(dir) {
			paths = append(paths, filepath.Join(dir, "opencode"))
		}
	}
	var olderTarget bool
	var existing actionexec.OpenCodeProbe
	var existingPath string
	seen := make(map[string]bool)
	for _, path := range paths {
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		if path != explicit && !safeOpenCodeCandidate(path) {
			continue
		}
		v, err := actionexec.ProbeOpenCode(ctx, path)
		if err != nil {
			continue
		}
		if v.Order >= 0 {
			status := "already supported"
			if v.Order > 0 {
				status = "newer than " + actionexec.OpenCodeVersion
			}
			fmt.Fprintf(out, "OpenCode %s at %s (%s; left unchanged).\n", v.Version, path, status)
			return finishOpenCode(out, home, explicit, path, settingsErr)
		}
		if path == target {
			olderTarget = true
		}
		if existingPath == "" {
			existingPath, existing = path, v
		}
	}
	if existingPath == "" {
		fmt.Fprintf(out, "OpenCode %s or newer is missing or could not be verified.\n", actionexec.OpenCodeVersion)
	} else {
		fmt.Fprintf(out, "OpenCode %s at %s is older than required (%s).\n", existing.Version, existingPath, actionexec.OpenCodeVersion)
	}
	before, err := os.Lstat(target)
	if !errors.Is(targetErr, os.ErrNotExist) && (targetErr != nil || !olderTarget || beforeFile == nil) {
		fmt.Fprintf(out, "OpenCode: refusing to replace the unrecognized entry at %s. Resolve the conflict, then retry. %s\n%s\n", target, openCodeRetry, openCodeSignIn)
		return nil
	}
	version, err := fetchOpenCode(ctx, asset, transport, target, before, beforeFile)
	if errors.Is(err, errOpenCodeDownload) {
		fmt.Fprintf(out, "OpenCode %s was not installed at %s: download failed (%s). Beacon will still install. When online, retry: %s\n%s\n",
			actionexec.OpenCodeVersion, target, asset.url(), openCodeRetry, openCodeSignIn)
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Installed OpenCode %s at %s.\n", version, target)
	return finishOpenCode(out, home, explicit, target, settingsErr)
}

func safeOpenCodeCandidate(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !supervisor.SafeRunPathDirectory(filepath.Dir(resolved)) {
		return false
	}
	info, err := os.Stat(resolved)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o022 == 0
}

func finishOpenCode(out io.Writer, home, explicit, selected string, settingsErr error) error {
	// A custom run setting wins, even when it is broken or older. Report the repair
	// instead of silently switching the owner's choice.
	if explicit != "" && explicit != selected {
		fmt.Fprintf(out, "Agent runs still point to %s. Fix that path or omit opencode in agent-runs.json to use %s.\n", explicit, selected)
	}
	if settingsErr != nil {
		fmt.Fprintln(out, "Agent-run settings could not be checked. Review agent-runs.json; the installer did not edit it.")
	}
	if !supervisor.SafeRunPathDirectory(filepath.Dir(actionexec.InstalledOpenCode(home))) {
		fmt.Fprintln(out, "Could not record the default OpenCode path: ~/.local/bin is not a safe user bin directory.")
	} else if err := actionexec.RecordOpenCode(home, selected); err != nil {
		fmt.Fprintf(out, "Could not record the default OpenCode path. Check the private .beacon-opencode-path file beside Beacon or set opencode explicitly in agent-runs.json to %s.\n", selected)
	}
	_, err := fmt.Fprintln(out, openCodeSignIn)
	return err
}

func (a openCodeAsset) url() string {
	return "https://" + openCodeReleaseHost + "/anomalyco/opencode/releases/download/v" + actionexec.OpenCodeVersion + "/" + a.name
}

var errOpenCodeDownload = errors.New("OpenCode release download failed")

func fetchOpenCode(ctx context.Context, asset openCodeAsset, transport http.RoundTripper, target string, before, beforeFile os.FileInfo) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	client := &http.Client{Transport: egress.Guard(egress.Addresses(openCodeInstallHosts()), transport), CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) != 1 || req.URL.Scheme != "https" || req.URL.Host != openCodeAssetHost || req.URL.User != nil {
			return errOpenCodeDownload
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.url(), nil)
	if err != nil {
		return "", errOpenCodeDownload
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", errOpenCodeDownload
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > openCodeAssetLimit {
		return "", errOpenCodeDownload
	}
	dir := filepath.Dir(target)
	if !supervisor.SafeRunPathDirectory(dir) {
		return "", errors.New("OpenCode install refused: ~/.local/bin is not a safe user bin directory")
	}
	archive, err := os.CreateTemp(dir, ".beacon-opencode-archive-")
	if err != nil {
		return "", fmt.Errorf("stage OpenCode archive: %w", err)
	}
	defer os.Remove(archive.Name())
	defer archive.Close()
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(archive, h), io.LimitReader(resp.Body, openCodeAssetLimit+1))
	if err != nil || size > openCodeAssetLimit {
		return "", errOpenCodeDownload
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != asset.sha {
		return "", fmt.Errorf("opencode_checksum_mismatch: SHA-256 mismatch for %s; refusing to install. Do not bypass verification; contact the Beacon maintainer", asset.url())
	}
	stage, err := os.CreateTemp(dir, ".beacon-opencode-")
	if err != nil {
		return "", fmt.Errorf("stage OpenCode binary: %w", err)
	}
	defer os.Remove(stage.Name())
	defer stage.Close()
	if err := extractOpenCode(stage, archive, size, strings.HasSuffix(asset.name, ".zip")); err != nil {
		return "", fmt.Errorf("extract pinned OpenCode executable: %w", err)
	}
	if err := errors.Join(stage.Chmod(0o755), approval.SyncPrivateFile(stage), stage.Close()); err != nil {
		return "", fmt.Errorf("stage OpenCode executable: %w", err)
	}
	v, err := actionexec.ProbeOpenCode(ctx, stage.Name())
	if err != nil || v.Version != actionexec.OpenCodeVersion {
		return "", fmt.Errorf("verified OpenCode asset did not run as version %s on this machine; nothing replaced", actionexec.OpenCodeVersion)
	}
	// Avoid clobbering a concurrent first install. For upgrades, refuse if anyone has
	// swapped the previously checked directory entry during the download or probe.
	if before == nil {
		err = os.Link(stage.Name(), target)
	} else {
		current, _ := os.Lstat(target)
		currentFile, _ := os.Stat(target)
		if !sameOpenCodeFile(before, current) || !sameOpenCodeFile(beforeFile, currentFile) {
			return "", errors.New("OpenCode destination changed during the download; nothing replaced")
		}
		err = os.Rename(stage.Name(), target)
	}
	if err != nil {
		return "", fmt.Errorf("publish OpenCode executable: %w", err)
	}
	return v.Version, approval.FlushDirectory(dir)
}

func sameOpenCodeFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime() == b.ModTime() && a.Mode() == b.Mode()
}

func extractOpenCode(dst io.Writer, archive *os.File, size int64, zipped bool) error {
	invalid := errors.New("expected a single regular opencode member")
	if zipped {
		z, err := zip.NewReader(archive, size)
		if err != nil || len(z.File) != 1 || z.File[0].Name != "opencode" || !z.File[0].Mode().IsRegular() || z.File[0].UncompressedSize64 > openCodeAssetLimit {
			return invalid
		}
		r, err := z.File[0].Open()
		if err != nil {
			return err
		}
		defer r.Close()
		_, err = io.Copy(dst, r)
		return err
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return err
	}
	gz, err := gzip.NewReader(archive)
	if err != nil {
		return err
	}
	defer gz.Close()
	r := tar.NewReader(gz)
	h, err := r.Next()
	if err != nil || h.Name != "opencode" || h.Typeflag != tar.TypeReg || h.Size > openCodeAssetLimit {
		return invalid
	}
	if _, err := io.Copy(dst, r); err != nil {
		return err
	}
	if _, err := r.Next(); err != io.EOF {
		return invalid
	}
	return nil
}
