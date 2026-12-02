package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/CrossTerra/beacon/internal/keychain"
	"golang.org/x/sys/unix"
)

const pairServiceQuestion = "Beacon's service will stop while this computer pairs, then start again. Continue?"
const pairRestartLimit = 30 * time.Second

var (
	errPairServiceDeclined = errors.New("pairing canceled; Beacon was not stopped")
	errPairServiceReserve  = errors.New("could not reserve the Beacon service")
	errPairServiceChanged  = errors.New("the Beacon service changed after the check. Beacon was not stopped; run this again")
)

type pairService struct {
	explicit, drainedOnce, stopped, wrote bool
	manager                               serviceManager
	prompts                               *keychain.SignalPrompts
	release                               func()
	stopCtx                               context.Context
	stopCancel                            context.CancelFunc
	stopDeadline                          time.Time
	oldPID, lastPID                       int
}

func (p *pairService) signalPrompts(a *app) *keychain.SignalPrompts {
	if p.prompts == nil {
		p.prompts = keychain.NewSignalPrompts(a.stdin, a.stderr)
	}
	return p.prompts
}

// Called at the rename, not after fsync: even an error syncing the directory can leave new files.
func (p *pairService) published() error { p.wrote = true; return nil }

func (a *app) pairHasTerminal() bool {
	if a.pairTerminal != nil {
		return a.pairTerminal()
	}
	in, inOK := a.stdin.(*os.File)
	out, outOK := a.stdout.(*os.File)
	log, logOK := a.stderr.(*os.File)
	if !inOK || !outOK || !logOK {
		return false
	}
	_, inErr := unix.IoctlGetWinsize(int(in.Fd()), unix.TIOCGWINSZ)
	_, outErr := unix.IoctlGetWinsize(int(out.Fd()), unix.TIOCGWINSZ)
	_, logErr := unix.IoctlGetWinsize(int(log.Fd()), unix.TIOCGWINSZ)
	return inErr == nil && outErr == nil && logErr == nil
}

func (p *pairService) wrapWait(ctx context.Context, a *app, dir string, fallback func() error) func() error {
	var tried bool
	return func() error {
		if p.stopCtx != nil {
			return p.waitForStop(a)
		}
		if tried {
			return fallback()
		}
		tried = true // Once #73's wait begins, don't switch to managed pairing mid-wait.
		if err := ctx.Err(); err != nil {
			return err
		}
		if !isInstalledSetupDir(dir) || !p.explicit && !a.pairHasTerminal() {
			return fallback()
		}
		p.manager = a.pairServiceManager
		if p.manager == nil {
			p.manager = newServiceManager(runtime.GOOS, a.setupServiceCommand)
		}
		if p.manager == nil {
			return fallback()
		}
		initial := p.manager.inspect(ctx)
		if !initial.owned {
			return fallback()
		}
		if !p.explicit {
			yes := p.signalPrompts(a).Confirm(ctx, pairServiceQuestion)
			fmt.Fprintln(a.stderr)
			if !yes {
				return errPairServiceDeclined
			}
		}
		var err error
		p.release, err = p.manager.reserve()
		if err != nil {
			return err
		}
		// The job may have changed while the operator was at the prompt. Never stop that job.
		job := p.manager.inspect(ctx)
		if err := ctx.Err(); err != nil {
			return err
		}
		if !job.owned || job.pid != initial.pid {
			return errPairServiceChanged
		}
		p.beginStop(ctx, a, job.pid)
		return p.waitForStop(a)
	}
}

func (p *pairService) beginStop(ctx context.Context, a *app, pid int) {
	p.oldPID, p.lastPID = pid, pid
	p.stopDeadline = a.now().Add(setupStopLimit)
	p.stopCtx, p.stopCancel = context.WithTimeout(context.WithoutCancel(ctx), setupStopLimit)
	p.manager.stop(p.stopCtx) // A command error can still mean shutdown is in progress.
	fmt.Fprintf(a.stderr, "Waiting for Beacon to finish stopping (up to %d seconds).\n", setupStopLimit/time.Second)
}

func (p *pairService) drained() bool {
	job := p.manager.inspect(p.stopCtx)
	if job.pid > 0 {
		p.lastPID = job.pid
	}
	return job.stopped && p.manager.exited(p.oldPID) && (p.lastPID == p.oldPID || p.manager.exited(p.lastPID))
}

func (p *pairService) waitForStop(a *app) error {
	// Once the manager and process are down, let flock retry. On contention keep polling
	// until the same deadline; the service's reaper can still own the lock after exit.
	for {
		if p.stopCtx.Err() != nil || !a.now().Before(p.stopDeadline) {
			return errSetupInstanceTimeout
		}
		if !p.drainedOnce && p.drained() {
			p.drainedOnce = true
			return nil
		}
		if err := waitSetupStopPoll(p.stopCtx, a, p.stopDeadline); err != nil {
			return errSetupInstanceTimeout
		}
		if p.drainedOnce {
			return nil
		}
	}
}

func (p *pairService) checkStopped(ctx context.Context) error {
	if p.stopCtx != nil {
		if !p.drained() || p.stopCtx.Err() != nil {
			return errSetupInstanceTimeout
		}
		p.stopped = true
	}
	return ctx.Err()
}

func (p *pairService) finish(ctx context.Context, a *app, dir string, result error) error {
	if p.release != nil {
		defer p.release()
	}
	if p.stopCancel == nil {
		return result // Offline as before; don't start a service that we didn't stop.
	}
	p.stopCancel()
	start := p.manager.startCommand()
	if errors.Is(result, errSetupInstanceTimeout) || !p.stopped {
		fmt.Fprintf(a.stderr, "Beacon could not confirm the service stopped. Pairing did not change any files. Wait a minute, then start Beacon with:\n  %s\nThen run this again.\n", start)
		return result
	}
	if result != nil && p.wrote {
		fmt.Fprintf(a.stderr, "Pairing changed files before it could finish. Beacon was left stopped. Leave the files in place, finish pairing with a new code, then start Beacon with:\n  %s\n", start)
		return result
	}
	return errors.Join(result, p.restart(ctx, a, dir))
}

func (p *pairService) restart(ctx context.Context, a *app, dir string) error {
	start := p.manager.startCommand()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pairRestartLimit)
	defer cancel()
	deadline := a.now().Add(pairRestartLimit)
	withinDeadline := func() bool { return ctx.Err() == nil && a.now().Before(deadline) }
	var startErr error
	attempted := false
	for withinDeadline() {
		job := p.manager.inspect(ctx)
		if !withinDeadline() {
			break
		}
		if job.owned && p.manager.ready(ctx, dir) {
			fmt.Fprintln(a.stderr, "Beacon is running again.")
			return nil
		}
		// Start once, as soon as the manager reports the job stopped. A failed or empty inspect is neither
		// stopped nor running, so keep inspecting until the deadline instead of giving up on the restart.
		// Never start while a job is running: launchd or systemd may have brought it back already.
		if job.stopped && !attempted {
			attempted = true
			if startErr = p.manager.start(ctx); startErr == nil {
				continue // Only possible once: check readiness without waiting for the first poll.
			}
		}
		if err := waitSetupStopPoll(ctx, a, deadline); err != nil {
			break
		}
	}
	if startErr != nil {
		return fmt.Errorf("could not restart Beacon: %w. After fixing the problem, start Beacon with:\n  %s", startErr, start)
	}
	if !attempted {
		return fmt.Errorf("could not confirm whether the Beacon service is stopped or running, so it was not started. If it is stopped, start it with:\n  %s", start)
	}
	return fmt.Errorf("the Beacon service did not answer after the restart. If it is stopped, start it with:\n  %s", start)
}
