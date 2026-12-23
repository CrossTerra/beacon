package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/coverage"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/logs"
	"github.com/CrossTerra/beacon/internal/runner"
	"github.com/CrossTerra/beacon/internal/service"
)

func (a *app) refuseRoot() error {
	euid := os.Geteuid
	if a.euid != nil {
		euid = a.euid
	}
	if euid() == 0 {
		return errors.New("refusing to run as root")
	}
	return nil
}

// cmdStatus prints the last pass from pass.json and, with --coverage, each source's coverage from coverage.json. It
// never opens credentials. --review also checks the configured Tailscale Serve route.
func (a *app) cmdStatus(ctx context.Context, args []string) error {
	fs, cfgPath := a.flags("status")
	cov := fs.Bool("coverage", false, "print each source's coverage: last success, last failure, flags, and Slack's channels")
	review := fs.Bool("review", false, "print the review origin and check the Tailscale Serve route")
	state := fs.String("state-dir", "", "private approval service state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("usage: beacon status [--coverage | --review] [--config PATH] [--state-dir DIR]")
	}
	if *review {
		dir, err := localstate.Dir(*state, false)
		if err != nil {
			return err
		}
		o, err := localstate.Load(dir)
		if err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Review origin:", o.URL())
		if !a.printApprovalAttention(ctx, dir) {
			fmt.Fprintln(a.stdout, "Approval status: unavailable")
		}
		return localstate.CheckServe(ctx, o, a.tailscale)
	}
	windowDir := *state
	if windowDir == "" && *cfgPath != "" {
		windowDir = filepath.Dir(*cfgPath)
		if dir, ok := localstate.SignalCollectorDir(*cfgPath); ok {
			windowDir = dir
		}
	}
	var live bool
	if dir, err := localstate.Dir(windowDir, false); err == nil {
		live = a.printApprovalAttention(ctx, dir)
		if !live {
			fmt.Fprintln(a.stdout, "Approval status: unavailable")
		}
	}
	cfg, err := a.loadConfig(*cfgPath)
	if err != nil {
		if live && *cfgPath == "" && !*cov && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	pass, passErr := service.ReadPass(cfg.StatePath())
	fmt.Fprint(a.stdout, service.FormatPass(pass, passErr))
	if dir, managed := localstate.PairedCollectorDir(cfg.Path); managed {
		pending, err := localstate.PairedEditPending(dir, cfg, func() ([]byte, error) { return localstate.ReadPairedCollectorRules(dir) })
		if err != nil {
			fmt.Fprintln(a.stdout, "Edited rules: unreadable")
		} else if pending {
			fmt.Fprintln(a.stdout, "Edited rules: not applied (rules_not_applied). Run beacon rules apply.")
		}
	}
	if !*cov {
		return nil
	}
	rec, err := coverage.Read(cfg.StatePath())
	if err != nil {
		fmt.Fprintln(a.stdout, "coverage: unreadable")
		return nil
	}
	fmt.Fprint(a.stdout, coverage.Format(rec, a.now()))
	return nil
}

func (a *app) cmdLock(ctx context.Context, args []string) error {
	fs, state := a.reviewFlags("lock")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: beacon lock [--state-dir DIR]")
	}
	dir, err := localstate.Dir(*state, false)
	if err != nil {
		return err
	}
	b, err := actsocket.Call(ctx, dir, approval.Object{"op": "lock"}, 0)
	if err != nil {
		return err
	}
	r, err := approval.ParseObject(b)
	if err != nil || len(r) != 1 || r["locked"] != true {
		return errors.New("the Go proposal socket could not end approval windows")
	}
	fmt.Fprintln(a.stdout, "Approval windows ended.")
	return nil
}

const logReadLimit = 8 << 20

func (a *app) cmdLogs(ctx context.Context, args []string) error {
	fs, state := a.reviewFlags("logs")
	serve := fs.Bool("service", false, "print the approval service log instead of the collector summary")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("usage: beacon logs [--service] [--state-dir DIR]")
	}
	return a.readLogs(ctx, runtime.GOOS, *state, *serve)
}

func (a *app) readLogs(ctx context.Context, platform, state string, serve bool) error {
	if serve && platform == "linux" {
		if state != "" { // The fixed journal selector cannot isolate a custom instance.
			return errors.New("on Linux, logs --service reads the installed user unit only; omit --state-dir")
		}
		read := a.serviceJournal
		if read == nil {
			read = readServiceJournal
		}
		return read(ctx, a.stdout)
	}
	var path string
	var err error
	name := "collector"
	if state == "" && !serve {
		path, err = a.collectorLogPath()
	} else {
		var dir string
		dir, err = localstate.Dir(state, false)
		if serve {
			name = "service"
			path = filepath.Join(dir, "serve.log")
		} else {
			path = filepath.Join(dir, "collector.log")
		}
	}
	if err == nil {
		err = copyPrivateLog(a.stdout, path, serve)
	}
	if errors.Is(err, os.ErrNotExist) {
		_, err = fmt.Fprintf(a.stdout, "no %s log yet\n", name)
	}
	return err
}

func copyPrivateLog(out io.Writer, path string, tail bool) error {
	f, err := approval.OpenPrivate(path, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	if tail {
		info, err := f.Stat()
		if err != nil {
			return err
		}
		// Snapshot the file length so appends cannot make this a live stream.
		_, err = io.Copy(out, io.NewSectionReader(f, max(0, info.Size()-logReadLimit), min(info.Size(), logReadLimit)))
		return err
	}
	_, err = io.Copy(out, io.LimitReader(f, logReadLimit))
	return err
}

func serviceJournalCommand(ctx context.Context) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", "--user", "--user-unit="+systemdBeaconUnit,
		"--no-pager", "--quiet", "--lines=200", "--output=cat")
	cmd.Env = []string{"LC_ALL=C"}
	cmd.WaitDelay = 100 * time.Millisecond
	return cmd
}

func readServiceJournal(ctx context.Context, out io.Writer) error {
	return copyServiceJournal(ctx, out, serviceJournalCommand)
}

func copyServiceJournal(ctx context.Context, out io.Writer, command func(context.Context) *exec.Cmd) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := command(ctx)
	pipe, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return errors.New("could not open the Beacon user journal")
	}
	n, err := io.Copy(out, io.LimitReader(pipe, logReadLimit))
	if n == logReadLimit || err != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	if err != nil {
		return err
	}
	if n != logReadLimit && waitErr != nil {
		return errors.New("could not read the Beacon user journal")
	}
	return nil
}

// recordPass writes pass.json. sources are the sources the pass collected, when it collected only some: a personal
// source another pass withheld stays listed until its own next pass. Nil means every source, but only for a
// report whose withheld accounting completed: a failure or an interrupted pass refreshed nothing, so it keeps
// every withheld row and omission.
func (a *app) recordPass(dir, instance string, rep *runner.Report, outcome string, sources []string) {
	p := service.Pass{At: a.now().UTC(), Outcome: outcome}
	if rep == nil || !rep.WithheldCounted {
		sources = []string{}
	}
	if sources != nil {
		ours := map[string]bool{}
		for _, s := range sources {
			ours[s] = true
		}
		oursKey := map[string]bool{}
		for s := range ours {
			oursKey[service.WithheldKey(s)] = true
		}
		if prev, err := service.ReadPass(dir); err == nil {
			for _, w := range prev.Withheld {
				if !ours[w.Source] {
					p.Withheld = append(p.Withheld, w)
				}
			}
			// Omissions belong to their source: this pass's sources start afresh, others carry over.
			for _, key := range prev.WithheldOmitted {
				if !oursKey[key] {
					p.WithheldOmitted = append(p.WithheldOmitted, key)
				}
			}
			// Unnamed omissions can belong to any source, so only a pass refreshing every source clears them.
			p.WithheldOverflow = prev.WithheldOverflow
		}
	}
	if rep != nil && rep.Lease != nil {
		switch {
		case rep.Lease.Held:
			p.Lease = service.LeaseHeld
			p.Holder = instance
			until := rep.Lease.Until.UTC()
			p.LeaseUntil = &until
		case rep.LeaseReason == "":
			p.Lease = service.LeaseOther
		default:
			p.Lease = service.LeaseNotTaken
		}
		p.LeaseReason = string(rep.LeaseReason)
	}
	if rep != nil {
		p.SendReason = string(rep.SendReason)
		for _, w := range rep.Withheld {
			p.Withheld = append(p.Withheld, service.Withheld{Source: w.Source, Prefix: w.Prefix, Reason: string(w.Reason)})
		}
	}
	// Bound the withheld rows here so they cannot fail the whole record, which also carries the held counts.
	var omitted []string
	p.Withheld, omitted = service.NewWithheld(p.Withheld)
	for _, key := range omitted {
		if !slices.Contains(p.WithheldOmitted, key) {
			p.WithheldOmitted = append(p.WithheldOmitted, key)
		}
	}
	if len(p.WithheldOmitted) > service.MaxHeldCounts {
		p.WithheldOmitted, p.WithheldOverflow = p.WithheldOmitted[:service.MaxHeldCounts], true
	}
	if rep != nil && rep.HeldCounted {
		counts := make([]service.HeldCount, 0, len(rep.Held))
		for _, c := range rep.Held {
			counts = append(counts, service.HeldCount{Source: c.Source, Reason: c.Reason, Items: c.Items})
		}
		p.Held = service.NewHeld(counts)
	} else if prev, err := service.ReadPass(dir); err == nil {
		// Nothing leaves the hold queue, so keep the last count (a lower bound) until a pass counts again.
		p.Held = prev.Held
	}
	if service.Failed(outcome) {
		prev, err := service.ReadPass(dir)
		p.Failures = service.NextFailures(prev, err == nil)
	}
	_ = service.WritePass(dir, p)
}

// failLoop records a persistent failure and, unless this is a one-shot run, waits before the non-zero exit. The
// wait is one poll interval, doubling up to 30 minutes, to prevent rapid restarts.
// Only SIGTERM during the wait is a clean exit. SIGINT still returns the failure. alreadyRecorded means the caller
// wrote pass.json, including the streak.
func (a *app) failLoop(once bool, dir string, poll time.Duration, interrupt context.Context, log *logs.Logger, reason logs.Reason, text string, alreadyRecorded bool) error {
	log.Log(logs.RunFailed, logs.Why(reason))
	if dir != "" && !alreadyRecorded {
		a.recordPass(dir, "", nil, string(reason), nil)
	}
	if !once && a.backoff(interrupt, poll, dir) {
		log.Log(logs.RunStopped)
		return nil
	}
	return runFailure{text: text}
}

// backoff waits. It reports whether SIGTERM stopped the wait. Any other interruption is not a clean stop.
func (a *app) backoff(interrupt context.Context, poll time.Duration, dir string) bool {
	n := 1
	if prev, err := service.ReadPass(dir); err == nil && prev.Failures > 0 {
		n = prev.Failures
	}
	if a.sleepFor(interrupt, service.Backoff(poll, n)) == nil {
		return false
	}
	return a.termFired()
}

func (a *app) sleepFor(interrupt context.Context, d time.Duration) error {
	if a.sleep != nil {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-interrupt.Done():
				cancel()
			case <-a.termDone():
				cancel()
			case <-ctx.Done():
			}
		}()
		return a.sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-interrupt.Done():
		return interrupt.Err()
	case <-a.termDone():
		return errors.New("stopped")
	case <-timer.C:
		return nil
	}
}

func (a *app) collectorLogPath() (string, error) {
	if a.collectorLog != nil {
		return a.collectorLog()
	}
	dir := a.vaultDir
	if dir == "" {
		var err error
		dir, err = localstate.DefaultDir()
		if err != nil {
			return "", err
		}
	}
	return filepath.Join(dir, "collector.log"), nil
}

// serviceStdout reports whether standard output is the collector log or the retired LaunchAgent's log.
func (a *app) serviceStdout(state string) bool {
	out, ok := a.stdout.(*os.File)
	if !ok {
		return false
	}
	if p, err := a.collectorLogPath(); err == nil && sameFile(p, int(out.Fd())) {
		return true
	}
	return sameFile(filepath.Join(state, service.StdoutName), int(out.Fd()))
}

// Rotate only a descriptor of this process that points to the collector's log, never terminal output.
func (a *app) rotateServiceLogs(dir string) {
	if p, err := a.collectorLogPath(); err == nil {
		a.rotateIfOurs(p, a.stdout)
		a.rotateIfOurs(p, a.stderr)
	}
	a.rotateIfOurs(filepath.Join(dir, service.StdoutName), a.stdout)
	a.rotateIfOurs(filepath.Join(dir, service.StderrName), a.stderr)
}

func (a *app) rotateIfOurs(path string, w io.Writer) {
	f, ok := w.(*os.File)
	if !ok || !sameFile(path, int(f.Fd())) {
		return
	}
	_ = service.Rotate(path, service.LogMaxBytes)
}

func sameFile(path string, fd int) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false
	}
	sys, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return sys.Dev == st.Dev && sys.Ino == st.Ino
}
