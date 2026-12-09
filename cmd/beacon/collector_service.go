package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"runtime"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

const collectorRestartQuestion = "Restart Beacon now to use the accepted collector configuration?"

func pairedManageFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("manage-service", false, "allow restarting the installed Beacon service without a terminal")
}

// Restart only a running installer-owned job for this state directory. Approval and
// publication have already succeeded; declining or failing to restart does not undo them.
func (a *app) restartPairedCollector(ctx context.Context, dir string, in *bufio.Reader, explicit bool) error {
	return a.restartConfiguredService(ctx, dir, in, explicit, collectorRestartQuestion, "collector accepted")
}

func (a *app) restartConfiguredService(ctx context.Context, dir string, in *bufio.Reader, explicit bool, question, saved string) error {
	if !isInstalledSetupDir(dir) {
		fmt.Fprintln(a.stderr, "Start or restart the Beacon service for this state directory to use the accepted configuration.")
		return nil
	}
	manager := a.pairServiceManager
	if manager == nil {
		manager = newServiceManager(runtime.GOOS, a.setupServiceCommand)
	}
	if manager == nil {
		fmt.Fprintln(a.stderr, "Start or restart Beacon with your service manager to use the accepted configuration.")
		return nil
	}
	manual := func() {
		fmt.Fprintf(a.stderr, "Restart Beacon to use the accepted configuration. If it is running, stop it first with:\n  %s\nThen start Beacon with:\n  %s\n", setupStopCommand(runtime.GOOS), manager.startCommand())
	}
	terminal := a.pairHasTerminal()
	if ctx.Err() != nil || !terminal && !explicit {
		manual()
		return nil
	}
	initial := manager.inspect(ctx)
	if initial.stopped {
		fmt.Fprintf(a.stderr, "Beacon was left stopped. Start Beacon when ready with:\n  %s\n", manager.startCommand())
		return nil
	}
	if !initial.owned {
		fmt.Fprintf(a.stderr, "Beacon could not verify a running installed service; it was not restarted. To start the installed service if it is stopped, run:\n  %s\n", manager.startCommand())
		return nil
	}
	if terminal {
		yes := keychain.NewSignalPrompts(in, a.stderr).Confirm(ctx, question)
		fmt.Fprintln(a.stderr)
		if !yes {
			manual()
			return nil
		}
	}
	release, err := manager.reserve()
	if err != nil {
		manual()
		return fmt.Errorf("%s, but Beacon was not restarted: %w", saved, err)
	}
	defer release()
	job := manager.inspect(ctx)
	if ctx.Err() != nil || !job.owned || job.pid != initial.pid {
		fmt.Fprintf(a.stderr, "The service changed; Beacon did not stop it. If it is stopped, use:\n  %s\n", manager.startCommand())
		return nil
	}
	p := pairService{manager: manager}
	p.beginStop(ctx, a, job.pid)
	defer p.stopCancel()
	if err := p.waitForStop(a); err == nil {
		// The process can exit before its reaper releases the instance lock.
		lock, err := approval.LockOfflineWaiting(dir, func() error { return p.waitForStop(a) })
		if err == nil {
			stopErr := p.checkStopped(p.stopCtx)
			if err := errors.Join(stopErr, lock.Close()); err == nil {
				return p.restart(ctx, a, dir)
			}
		}
	}
	return fmt.Errorf("%s, but Beacon could not confirm the service stopped. If it is stopped, start it with:\n  %s", saved, manager.startCommand())
}
