package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"golang.org/x/sys/unix"
)

type serviceManager interface {
	inspect(context.Context) serviceJob
	reserve() (func(), error)
	stop(context.Context)
	start(context.Context) error // returns only safe, operator-facing diagnostics
	startCommand() string
	exited(pid int) bool
	ready(context.Context, string) bool
}

type serviceJob struct {
	pid            int
	owned, stopped bool // owned means a running, verified installer job
}

type serviceCommand func(context.Context, string, ...string) ([]byte, error)

type installedService struct {
	run                      serviceCommand
	bin, unit, state, config string
}

type launchdService struct {
	installedService
	domain string
}

type systemdService struct{ installedService }

const systemdBeaconUnit = systemdBeaconName + ".service"
const installReceiptName = ".beacon-installed.sha256"

func newServiceManager(platform string, run serviceCommand) serviceManager {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return nil
	}
	if run == nil {
		run = runSetupServiceCommand
	}
	s := installedService{run: run, bin: filepath.Join(home, ".local/bin/beacon")}
	switch platform {
	case "darwin":
		s.state = filepath.Join(home, "Library/Application Support/beacon")
		s.config = filepath.Join(s.state, "config.yaml")
		s.unit = filepath.Join(home, "Library/LaunchAgents", launchdBeaconLabel+".plist")
	case "linux":
		xdg := func(key, fallback string) string {
			if v := os.Getenv(key); filepath.IsAbs(v) {
				return filepath.Clean(v)
			}
			return filepath.Join(home, fallback)
		}
		config := xdg("XDG_CONFIG_HOME", ".config")
		s.state = filepath.Join(xdg("XDG_STATE_HOME", ".local/state"), "beacon")
		s.config = filepath.Join(config, "beacon/config.yaml")
		s.unit = filepath.Join(config, "systemd/user", systemdBeaconUnit)
	default:
		return nil
	}
	if config := os.Getenv("BEACON_CONFIG"); config != "" {
		s.config = config
	}
	if !filepath.IsAbs(s.config) || strings.ContainsAny(s.bin+s.state+s.config+s.unit, "\r\n") {
		return nil
	}
	if platform == "darwin" {
		return launchdService{s, fmt.Sprintf("gui/%d", os.Getuid())}
	}
	return systemdService{s}
}

func (s installedService) command(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return s.run(ctx, name, args...)
}

// Serialize service changes with both installers and other managed pairing attempts.
func (s installedService) reserve() (func(), error) {
	path := filepath.Join(filepath.Dir(s.bin), ".beacon-install.lock")
	if err := os.Mkdir(path, 0o700); err != nil {
		return nil, fmt.Errorf("%w: cannot take the install lock at %q. If no install or pairing is running, ask for help checking that lock", errPairServiceReserve, path)
	}
	release := func() { _ = os.Remove(path) }
	if !s.recordedBinary() {
		release()
		return nil, fmt.Errorf("%w: %v", errPairServiceReserve, errPairServiceReceipt)
	}
	return release, nil
}

var errPairServiceReceipt = errors.New("the installed Beacon binary does not match its install receipt; reinstall Beacon with your trusted install command")

func (s installedService) recordedBinary() bool {
	open := func(path string) *os.File {
		info, ok := ownedServiceFile(path)
		if !ok {
			return nil
		}
		f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil
		}
		if current, err := f.Stat(); err != nil || !os.SameFile(info, current) {
			f.Close()
			return nil
		}
		return f
	}
	receipt := open(filepath.Join(filepath.Dir(s.bin), installReceiptName))
	if receipt == nil {
		return false
	}
	defer receipt.Close()
	const digestLen = 2 * sha256.Size
	want, err := io.ReadAll(io.LimitReader(receipt, digestLen+2))
	if err != nil || len(strings.TrimSuffix(string(want), "\n")) != digestLen {
		return false
	}
	bin := open(s.bin)
	if bin == nil {
		return false
	}
	defer bin.Close()
	hash := sha256.New()
	_, err = io.Copy(hash, bin)
	return err == nil && strings.TrimSuffix(string(want), "\n") == fmt.Sprintf("%x", hash.Sum(nil))
}

// Service-manager output can contain arbitrary paths and job details. Only emit
// exact known messages or a numeric exit code, never raw output or error text.
func serviceStartError(manager, unit string, reply []byte, err error) error {
	if err == nil {
		return nil
	}
	message := strings.TrimSpace(string(reply))
	switch {
	case manager == "launchd" && (message == "Bootstrap failed: 5: Input/output error" || message == "Bootstrap failed: 13: Permission denied"),
		manager == "systemd" && (message == "Failed to connect to bus: No medium found" || message == "Failed to start "+unit+": Unit "+unit+" is masked."):
		return fmt.Errorf("%s refused to start Beacon (%s)", manager, message)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() >= 0 {
		return fmt.Errorf("%s refused to start Beacon (exit code %d)", manager, exit.ExitCode())
	}
	return fmt.Errorf("the start command for %s failed or timed out", manager)
}

// Signal 0 only checks existence; any error other than ESRCH leaves the exit unconfirmed.
func (installedService) exited(pid int) bool {
	return pid > 0 && errors.Is(unix.Kill(pid, 0), unix.ESRCH)
}

func (installedService) ready(ctx context.Context, dir string) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return proposalSocketReady(ctx, dir)
}

func proposalSocketReady(ctx context.Context, dir string) bool {
	reply, err := actsocket.Call(ctx, dir, approval.Object{"op": "types"}, 0)
	if err != nil {
		return false
	}
	obj, err := approval.ParseObject(reply)
	_, ok := obj["types"].([]any)
	return err == nil && len(obj) == 1 && ok
}

func (s installedService) args() []string {
	return []string{s.bin, "serve", "--state-dir", s.state, "--config", s.config}
}

func ownedServiceFile(path string) (os.FileInfo, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
		return nil, false
	}
	return info, int(info.Sys().(*syscall.Stat_t).Uid) == os.Getuid()
}

// Check the backing unit too: launchd loads it afresh on restart, and a systemd
// status line alone doesn't describe drop-ins or non-ExecStart directives.
func (s installedService) matchesUnit(want string) bool {
	bin, ok := ownedServiceFile(s.bin)
	if !ok || bin.Mode().Perm()&0o100 == 0 {
		return false
	}
	info, ok := ownedServiceFile(s.unit)
	if !ok || info.Size() != int64(len(want)) {
		return false
	}
	f, err := os.Open(s.unit)
	if err != nil {
		return false
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(len(want))+1))
	return err == nil && string(data) == want
}

func (s launchdService) target() string { return s.domain + "/" + launchdBeaconLabel }

func (s launchdService) ctl(ctx context.Context, args ...string) ([]byte, error) {
	return s.command(ctx, "/bin/launchctl", args...)
}

func (s launchdService) inspect(ctx context.Context) serviceJob {
	reply, err := s.ctl(ctx, "print", s.target())
	if err != nil {
		if !strings.Contains(string(reply), `Could not find service "`+launchdBeaconLabel+`" in domain`) {
			return serviceJob{}
		}
		_, err := s.ctl(ctx, "print", s.domain)
		return serviceJob{stopped: err == nil}
	}
	var lines []string
	for _, l := range strings.Split(string(reply), "\n") {
		lines = append(lines, strings.TrimSpace(l))
	}
	fields := serviceProperties(lines, " = ")
	pid, _ := strconv.Atoi(fields["pid"])
	job := serviceJob{pid: pid}
	args := "\narguments = {\n" + strings.Join(s.args(), "\n") + "\n}\n"
	if pid > 0 && fields["path"] == s.unit && fields["program"] == s.bin && fields["state"] == "running" &&
		strings.Contains(strings.Join(lines, "\n"), args) && s.matchesUnit(s.unitText()) && s.enabled(ctx) {
		job.owned = true
	}
	return job
}

func (s launchdService) enabled(ctx context.Context) bool {
	reply, err := s.ctl(ctx, "print-disabled", s.domain)
	if err != nil || !strings.Contains(string(reply), "disabled services = {") {
		return false
	}
	for _, l := range strings.Split(string(reply), "\n") {
		if name, value, ok := strings.Cut(strings.TrimSpace(l), "=>"); ok && strings.TrimSpace(name) == `"`+launchdBeaconLabel+`"` {
			return strings.TrimSpace(value) == "enabled" || strings.TrimSpace(value) == "false"
		}
	}
	return true
}

func (s launchdService) stop(ctx context.Context) { _, _ = s.ctl(ctx, "bootout", s.target()) }

func (s launchdService) start(ctx context.Context) error {
	// Like the installer, retry bootstrap error 5 with a short backoff, but only
	// while the job is still unloaded and the backing unit still matches.
	for _, delay := range []time.Duration{time.Second, 2 * time.Second, 0} {
		if !s.inspect(ctx).stopped || !s.matchesUnit(s.unitText()) || !s.enabled(ctx) {
			return errors.New("the Beacon job is loaded, or its service file or enablement changed")
		}
		if !s.recordedBinary() {
			return errPairServiceReceipt
		}
		reply, err := s.ctl(ctx, "bootstrap", s.domain, s.unit)
		var exit *exec.ExitError
		if err == nil || delay == 0 || !(strings.Contains(string(reply), "Bootstrap failed: 5:") || errors.As(err, &exit) && exit.ExitCode() == 5) {
			return serviceStartError("launchd", launchdBeaconLabel, reply, err)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.New("launchd did not start Beacon in time")
		case <-timer.C:
		}
	}
	return errors.New("the Beacon service did not start")
}

func (launchdService) startCommand() string {
	return `launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/` + launchdBeaconLabel + `.plist"`
}

func (s systemdService) ctl(ctx context.Context, args ...string) ([]byte, error) {
	return s.command(ctx, "/usr/bin/systemctl", append([]string{"--user"}, args...)...)
}

func (s systemdService) inspect(ctx context.Context) serviceJob {
	reply, err := s.ctl(ctx, "show", "--all", "--property=Id,LoadState,ActiveState,MainPID,FragmentPath,DropInPaths,NeedDaemonReload,ExecStart", systemdBeaconUnit)
	if err != nil {
		return serviceJob{}
	}
	p := serviceProperties(strings.Split(string(reply), "\n"), "=")
	pid, err := strconv.Atoi(p["MainPID"])
	if err != nil || pid < 0 || p["Id"] != systemdBeaconUnit {
		return serviceJob{}
	}
	job := serviceJob{pid: pid}
	job.stopped = pid == 0 && (p["ActiveState"] == "inactive" || p["ActiveState"] == "failed")
	job.owned = pid > 0 && p["ActiveState"] == "active" && s.matchesLoadedUnit(p)
	return job
}

func (s systemdService) matchesLoadedUnit(p map[string]string) bool {
	dropins, found := p["DropInPaths"]
	// systemctl renders the D-Bus argv joined with spaces. The exact on-disk
	// unit check below also verifies argument boundaries and all other directives.
	exec := "{ path=" + s.bin + " ; argv[]=" + strings.Join(s.args(), " ") + " ; ignore_errors=no ; "
	return found && dropins == "" && p["LoadState"] == "loaded" &&
		p["FragmentPath"] == s.unit && p["NeedDaemonReload"] == "no" &&
		strings.HasPrefix(p["ExecStart"], exec) && strings.Count(p["ExecStart"], "{ path=") == 1 && s.matchesUnit(s.unitText())
}

func serviceProperties(lines []string, sep string) map[string]string {
	fields := make(map[string]string)
	for _, l := range lines {
		if k, v, ok := strings.Cut(l, sep); ok {
			if _, exists := fields[k]; exists {
				fields[k] = "\x00" // ambiguous output cannot match
			} else {
				fields[k] = v
			}
		}
	}
	return fields
}

func (s systemdService) stop(ctx context.Context) {
	_, _ = s.ctl(ctx, "stop", "--no-block", systemdBeaconUnit)
}

func (s systemdService) start(ctx context.Context) error {
	reply, err := s.ctl(ctx, "show", "--all", "--property=LoadState,FragmentPath,DropInPaths,NeedDaemonReload,ExecStart", systemdBeaconUnit)
	if err != nil {
		return serviceStartError("systemd", systemdBeaconUnit, reply, err)
	}
	if !s.matchesLoadedUnit(serviceProperties(strings.Split(string(reply), "\n"), "=")) {
		return errors.New("the Beacon service unit changed")
	}
	if !s.recordedBinary() {
		return errPairServiceReceipt
	}
	reply, err = s.ctl(ctx, "start", "--no-block", systemdBeaconUnit)
	return serviceStartError("systemd", systemdBeaconUnit, reply, err)
}

func (systemdService) startCommand() string { return "systemctl --user start " + systemdBeaconName }

// These are the exact installed units from scripts/install.sh's render_unit.
// TestPairServiceMatchesInstaller checks the shared format without calling a manager.
func (s launchdService) unitText() string {
	xml := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>dev.beacon.serve</string>
<key>ProgramArguments</key><array>
<string>%s</string><string>serve</string>
<string>--state-dir</string><string>%s</string>
<string>--config</string><string>%s</string>
</array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>ExitTimeOut</key><integer>30</integer><key>Umask</key><integer>63</integer>
<key>AbandonProcessGroup</key><true/>
<key>StandardErrorPath</key><string>%s</string>
</dict></plist>
`, xml(s.bin), xml(s.state), xml(s.config), xml(s.state+"/serve.log"))
}

func (s systemdService) unitText() string {
	quote := func(path string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$").Replace(path) + `"`
	}
	return fmt.Sprintf(`[Unit]
Description=Beacon approvals and collector

[Service]
ExecStart=%s serve --state-dir %s --config %s
Restart=on-failure
KillMode=control-group
TimeoutStopSec=30
UMask=0077

[Install]
WantedBy=default.target
`, quote(s.bin), quote(s.state), quote(s.config))
}
