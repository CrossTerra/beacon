package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

const (
	launchdBeaconLabel = "dev.beacon.serve"
	systemdBeaconName  = "beacon"
	setupStopLimit     = 60 * time.Second
	setupStopPoll      = time.Second
)

// TestSetupStopCommandsMatchInstallDocs keeps the documented commands and this hint in sync.
func setupStopCommand(platform string) string {
	switch platform {
	case "darwin":
		return `launchctl bootout "gui/$(id -u)/` + launchdBeaconLabel + `"`
	case "linux":
		return "systemctl --user stop " + systemdBeaconName
	default:
		return "your service manager's stop command"
	}
}

var (
	errSetupInstanceBusy    = fmt.Errorf("setup_service_busy: the Beacon service is still running or its instance lock is held; stop it with %s, then retry setup", setupStopCommand(runtime.GOOS))
	errSetupInstanceTimeout = fmt.Errorf("setup_stop_timeout: the instance lock was not released within %d seconds; check for a manually started beacon serve, another setup command at its prompt, or a running migration, then retry setup", setupStopLimit/time.Second)
)

// setupInstanceWait is called only on contention; --check-stopped stays an immediate lock probe.
func (a *app) setupInstanceWait(ctx context.Context, dir string) approval.InstanceWait {
	var deadline time.Time
	return func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if deadline.IsZero() {
			deadline = a.now().Add(setupStopLimit)
			// The installed job's status is not evidence about an arbitrary --state-dir.
			stopping := isInstalledSetupDir(dir) && a.setupServiceStopping(ctx, runtime.GOOS)
			if err := ctx.Err(); err != nil {
				return err
			}
			if !stopping {
				return errSetupInstanceBusy
			}
			fmt.Fprintf(a.stderr, "Waiting for Beacon to finish stopping (up to %d seconds).\n", setupStopLimit/time.Second)
		}
		return waitSetupStopPoll(ctx, a, deadline)
	}
}

func waitSetupStopPoll(ctx context.Context, a *app, deadline time.Time) error {
	remaining := deadline.Sub(a.now())
	if remaining <= 0 {
		return errSetupInstanceTimeout
	}
	if err := a.sleepFor(ctx, min(setupStopPoll, remaining)); err != nil {
		return err
	}
	return ctx.Err()
}

func isInstalledSetupDir(dir string) bool {
	installed, err := localstate.DefaultDir()
	if err != nil || filepath.Base(installed) != filepath.Base(dir) {
		return false
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(installed))
	return err == nil && filepath.Join(parent, filepath.Base(installed)) == dir
}

func (a *app) setupServiceStopping(ctx context.Context, platform string) bool {
	run := a.setupServiceCommand
	if run == nil {
		run = runSetupServiceCommand
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	switch platform {
	case "darwin":
		target := fmt.Sprintf("gui/%d/%s", os.Getuid(), launchdBeaconLabel)
		reply, err := run(ctx, "/bin/launchctl", "print", target)
		// Like the installer, distinguish an unloaded job from a failed inspection. A bootout
		// can unload the job before the service (or its reaper) has released the lock.
		return ctx.Err() == nil && err != nil && strings.Contains(string(reply), `Could not find service "`+launchdBeaconLabel+`" in domain`)
	case "linux":
		reply, err := run(ctx, "systemctl", "--user", "show", "--property=ActiveState", "--value", systemdBeaconName+".service")
		return ctx.Err() == nil && err == nil && strings.TrimSpace(string(reply)) == "deactivating"
	default:
		return false
	}
}

var runSetupServiceCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"LC_ALL=C"}
	if filepath.Base(name) == "systemctl" {
		// Pass only user-bus routing variables, never the rest of the caller's environment.
		for _, key := range []string{"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"} {
			if value, ok := os.LookupEnv(key); ok {
				cmd.Env = append(cmd.Env, key+"="+value)
			}
		}
	}
	cmd.WaitDelay = 100 * time.Millisecond
	return cmd.CombinedOutput()
}
