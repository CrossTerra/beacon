package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

func (a *app) doctorServiceStatus(ctx context.Context, platform string) doctorService {
	run := a.setupServiceCommand
	if run == nil {
		run = runDoctorServiceCommand
	}
	query := func(name string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return run(ctx, name, args...)
	}
	state := func(loaded, running bool) doctorService {
		return doctorService{Loaded: doctorValue(loaded), Running: doctorValue(running)}
	}
	switch platform {
	case "darwin":
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		b, err := query("/bin/launchctl", "print", domain+"/"+launchdBeaconLabel)
		if err != nil {
			if strings.Contains(string(b), `Could not find service "`+launchdBeaconLabel+`" in domain`) {
				if _, err := query("/bin/launchctl", "print", domain); err == nil {
					return state(false, false)
				}
			}
			return doctorService{}
		}
		for _, line := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "state = "); ok {
				switch v {
				case "running":
					return state(true, true)
				case "not running", "waiting", "spawn scheduled", "exited", "starting", "stopping", "dead":
					return state(true, false)
				}
				break
			}
		}
		return doctorService{Loaded: doctorValue(true)}
	case "linux":
		b, err := query("/usr/bin/systemctl", "--user", "show", "--all", "--property=Id,LoadState,ActiveState,SubState", systemdBeaconUnit)
		if err != nil {
			return doctorService{}
		}
		p := serviceProperties(strings.Split(string(b), "\n"), "=")
		if p["Id"] != systemdBeaconUnit {
			return doctorService{}
		}
		switch p["LoadState"] {
		case "not-found", "masked":
			if p["ActiveState"] == "inactive" || p["ActiveState"] == "failed" {
				return state(false, false)
			}
		case "loaded":
			switch p["ActiveState"] {
			case "active":
				switch p["SubState"] {
				case "running":
					return state(true, true)
				case "exited":
					return state(true, false)
				}
			case "inactive", "failed", "activating", "deactivating", "reloading", "maintenance":
				return state(true, false)
			}
			return doctorService{Loaded: doctorValue(true)}
		}
	}
	return doctorService{}
}

var runDoctorServiceCommand serviceCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"LC_ALL=C"}
	if name == "/usr/bin/systemctl" {
		// Do not follow an ambient D-Bus address, which could select TCP.
		cmd.Env = append(cmd.Env, fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", os.Getuid()))
	}
	cmd.WaitDelay = 100 * time.Millisecond
	return cmd.CombinedOutput()
}
