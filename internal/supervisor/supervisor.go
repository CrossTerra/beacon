// Package supervisor manages the lifetime of jobs started by the Go service. A separate reaper
// owns the processes so it can finish cleanup even if the service cannot run any Go code.
package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/CrossTerra/beacon/internal/statefile"
)

type Supervisor struct {
	life, input   *os.File
	descriptors   *os.File
	cmd           *exec.Cmd
	stopping      chan struct{}
	done          chan struct{}
	err           error // published by closing done
	stopOnce      sync.Once
	wireFailed    atomic.Bool
	wireSlot      chan struct{}
	replyMu       sync.Mutex
	issued        uint64
	pending       *pendingReply
	stopLimit     time.Duration
	attributeWait time.Duration
	replyCeiling  time.Duration
	diagnostics   io.Writer
	diagnosticMu  sync.Mutex
	next          atomic.Uint64
	runsMu        sync.Mutex
	runs          map[uint64]*Run
}

type pendingReply struct {
	seq      uint64
	op       string
	reply    chan message
	answered chan struct{}
	watchdog *time.Timer
}

// Open starts the reaper and waits for the previous session's sweep. The service already owns
// instance.lock. The reaper inherits a duplicate of the *same* locked file description, so no new
// instance can race its cleanup after service death. No jobs start until StartFixed or PrepareRun.
func Open(ctx context.Context, dir string, lock *statefile.InstanceLock, opts Options) (*Supervisor, error) {
	self, err := os.Executable()
	if err != nil || lock == nil || os.Geteuid() == 0 {
		return nil, ErrReaper
	}
	lifeIn, lifeOut, err := os.Pipe()
	if err != nil {
		return nil, ErrReaper
	}
	defer lifeIn.Close()
	inputR, inputW, err := os.Pipe()
	if err != nil {
		lifeOut.Close()
		return nil, ErrReaper
	}
	defer inputR.Close()
	replyR, replyW, err := os.Pipe()
	if err != nil {
		lifeOut.Close()
		inputW.Close()
		return nil, ErrReaper
	}
	defer replyW.Close()
	sendFD, recvFD, err := descriptorPair()
	if err != nil {
		lifeOut.Close()
		inputW.Close()
		replyR.Close()
		return nil, ErrReaper
	}
	defer recvFD.Close()
	cmd := exec.Command(self, "serve", "--reaper", dir)
	cmd.Env = []string{}
	cmd.Stdin = inputR
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	done := make(chan struct{})
	if err := lock.StartReaper(done, func(f *os.File) error {
		cmd.ExtraFiles = []*os.File{f, lifeIn, replyW, recvFD}
		return cmd.Start()
	}); err != nil {
		lifeOut.Close()
		inputW.Close()
		replyR.Close()
		sendFD.Close()
		return nil, ErrReaper
	}
	// No service-side writer of replies (otherwise EOF would not report reaper death).
	replyW.Close()
	recvFD.Close()
	p := periods{opts.Grace, opts.KillWait, opts.PrepareWait}
	t := p.timing()
	attrWait := opts.AttributeWait
	if attrWait <= 0 || attrWait > attributeWait {
		attrWait = attributeWait
	}
	s := &Supervisor{life: lifeOut, input: inputW, descriptors: sendFD, cmd: cmd, stopLimit: t.grace + t.killWait + reaperSlack,
		wireSlot: make(chan struct{}, 1), stopping: make(chan struct{}), done: done, runs: make(map[uint64]*Run),
		attributeWait: attrWait, replyCeiling: reaperReplyCeiling, diagnostics: opts.Diagnostics}
	go s.watch(replyR)
	if _, err := s.call(ctx, request{Op: "open", Periods: &p}, s.stopLimit); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

func (s *Supervisor) watch(reply *os.File) {
	readerDone := make(chan error, 1)
	go func() {
		defer reply.Close()
		err := s.readReplies(reply)
		if err != nil {
			s.failWire()
		}
		s.replyMu.Lock()
		if s.pending != nil {
			s.pending.watchdog.Stop()
		}
		s.replyMu.Unlock()
		readerDone <- err
	}()
	waitErr := s.cmd.Wait()
	code := -1
	if state := s.cmd.ProcessState; state != nil {
		code = state.ExitCode()
		if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			code = 128 + int(status.Signal())
		}
	}
	// Deliver completions written before exit, then fail any unresolved runs.
	if err := <-readerDone; err != nil || waitErr != nil || s.wireFailed.Load() {
		s.diagnostic("reaper_exit code=%d\n", code)
		s.err = ErrReaper
		if code == unconfirmed {
			s.err = ErrUnconfirmed
		}
	}
	s.runsMu.Lock()
	defer s.runsMu.Unlock()
	for _, r := range s.runs {
		r.err = ErrUnconfirmed
		close(r.done)
	}
	clear(s.runs)
	close(s.done)
}

func (s *Supervisor) readReplies(reply *os.File) error {
	var received uint64
	scan := wireScanner(reply)
	for scan.Scan() {
		var m message
		if !decodeFrame(scan.Bytes(), &m) {
			return ErrReaper
		}
		if m.Seq == 0 {
			switch {
			case m.Finished != 0 && m.Exited == 0 && m.PID == 0 && m.RunID == "" && m.Reason == "" && m.err() != ErrReaper && m.Error != codeAttribute && (m.Cleaned || m.Error == codeRecovery):
				s.finishRun(m.Finished, m.Exit, m.err(), m.Cleaned)
			case m.Exited != 0 && m.Finished == 0 && m.PID == 0 && m.RunID == "" && m.Error == "" && !m.Cleaned:
				s.reportExit(m.Exited, LeaderExit{Code: m.Exit, Reason: m.Reason})
			default:
				return ErrReaper
			}
			continue
		}
		if !m.validReply() || m.Seq != received+1 {
			return ErrReaper
		}
		s.replyMu.Lock()
		p := s.pending
		if p == nil || p.seq != m.Seq || !validOperationReply(p.op, m) {
			s.replyMu.Unlock()
			return ErrReaper
		}
		p.watchdog.Stop()
		p.reply <- m
		close(p.answered)
		s.pending = nil
		s.replyMu.Unlock()
		received = m.Seq // a timed-out request's reply cannot satisfy a later call
	}
	if scan.Err() != nil || s.Ready() {
		return ErrReaper
	}
	return nil
}

func validOperationReply(op string, m message) bool {
	switch op {
	case "open":
		return m.PID == 0 && m.RunID == "" && (m.Error == "" || m.Error == codeRecovery || m.Error == codeSession)
	case "fixed":
		return m.PID == 0 && m.RunID == "" && (m.Error == "" || m.Error == codeLaunch)
	case "prepare":
		return m.RunID == "" && (m.PID > 0 || m.Error == codeLaunch || m.Error == codeCheckout || m.Error == codeBusy)
	case "release":
		return m.PID == 0 && m.RunID == "" && (m.Error == "" || m.Error == codeStopped || m.Error == codeTimeout || m.Error == codeLaunch || m.Error == codeCheckout || m.Error == codeExecutable || m.Error == codeRecovery)
	case "stop":
		return m.PID == 0 && m.RunID == "" && m.Error == ""
	case "attribute":
		return m.PID == 0 && (m.RunID == "" || statefile.ValidID(m.RunID, "run")) && (m.Error == "" || m.Error == codeAttribute)
	default:
		return false
	}
}

func (s *Supervisor) diagnostic(format string, arg any) {
	if s.diagnostics != nil {
		s.diagnosticMu.Lock()
		defer s.diagnosticMu.Unlock()
		_, _ = fmt.Fprintf(s.diagnostics, format, arg)
	}
}

func (s *Supervisor) call(ctx context.Context, r request, wait time.Duration) (message, error) {
	deadline := time.Now().Add(wait)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	timeout := func() (message, error) {
		s.diagnostic("reaper_timeout op=%s\n", r.Op)
		return message{}, ErrTimeout
	}
	// Keep descriptor parcels and their control frames serialized, including after a timeout.
	select {
	case s.wireSlot <- struct{}{}:
		defer func() { <-s.wireSlot }()
	case <-s.stopping:
		return message{}, ErrStopped
	case <-ctx.Done():
		return message{}, ctx.Err()
	case <-timer.C:
		return timeout()
	}
	// A timed-out caller can leave exactly one request in the reaper. Don't
	// risk a partial write against its busy input pipe (especially a large
	// prepare), or queue a run command behind an unresponsive reaper.
	s.replyMu.Lock()
	prior := s.pending
	s.replyMu.Unlock()
	if prior != nil {
		select {
		case <-prior.answered:
		case <-s.stopping:
			return message{}, ErrStopped
		case <-ctx.Done():
			return message{}, ctx.Err()
		case <-timer.C:
			return timeout()
		}
	}
	if !s.Ready() {
		return message{}, ErrStopped
	}
	if err := ctx.Err(); err != nil {
		return message{}, err
	}
	if r.Op == "release" && r.Until == 0 {
		// Keep the permit and exec probe strictly inside the reply budget, even after queuing.
		until := deadline.Add(-reaperSlack)
		if !time.Now().Before(until) {
			return timeout()
		}
		r.Until = until.UnixNano()
	}
	// Only the holder of wireSlot can issue another request. Publish the sequence
	// to the reply reader only after the entire request has been encoded.
	r.Seq = s.issued + 1
	b, err := json.Marshal(r)
	if err != nil || len(b) > maxFrame {
		return message{}, ErrLaunch
	}
	if !time.Now().Before(deadline) {
		return timeout()
	}
	p := &pendingReply{seq: r.Seq, op: r.Op, reply: make(chan message, 1), answered: make(chan struct{})}
	s.replyMu.Lock()
	s.issued = r.Seq
	s.pending = p
	p.watchdog = time.AfterFunc(s.replyCeiling, func() {
		s.replyMu.Lock()
		defer s.replyMu.Unlock()
		if s.pending == p && s.Ready() {
			s.diagnostic("reaper_unresponsive op=%s\n", p.op)
			s.failWire()
		}
	})
	s.replyMu.Unlock()
	if r.Op == "prepare" && r.Command != nil && r.Command.descriptorCount() != 0 {
		if err := sendCommandFiles(s.descriptors, r.Ticket, r.Command); err != nil {
			s.failWire()
			return message{}, ErrReaper
		}
	}
	if err := wireWrite(s.input, b, minDeadline(deadline, time.Now().Add(wireTimeout))); err != nil {
		// An incomplete frame (or an unmatched descriptor parcel) cannot be safely skipped.
		s.failWire()
		return message{}, ErrReaper
	}
	select {
	case m := <-p.reply:
		return m, m.err()
	case <-s.stopping:
		select {
		case m := <-p.reply: // a startup refusal can be followed immediately by EOF
			return m, m.err()
		default:
			return message{}, ErrReaper // the request may already have changed state
		}
	case <-ctx.Done():
		return message{}, ctx.Err()
	case <-timer.C:
		select {
		case m := <-p.reply: // prefer a reply already received during a scheduling stall
			return m, m.err()
		default:
			return timeout()
		}
	}
}

func (s *Supervisor) failWire() {
	if s.Ready() && s.wireFailed.CompareAndSwap(false, true) {
		s.BeginShutdown()
		if s.cmd != nil {
			// If lifetime EOF cannot wake the reaper, bound the wait and
			// preserve the marker for the next startup's recovery sweep.
			go func() { _ = s.Close() }()
		}
	}
}

func minDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// StartFixed supplies the fixed collector and watch list once, after startup recovery.
func (s *Supervisor) StartFixed(jobs []FixedJob) error {
	_, err := s.call(context.Background(), request{Op: "fixed", Jobs: jobs}, fixedWait)
	return err
}

// Attribute resolves a connect-time kernel PID. A failed lookup through the reaper isn't the
// unattributed identity: the socket must refuse that connection rather than lose run ownership.
func (s *Supervisor) Attribute(pid int) (string, error) {
	m, err := s.call(context.Background(), request{Op: "attribute", PID: pid}, s.attributeWait)
	return m.RunID, err
}

// BeginShutdown closes the only writer of the lifetime pipe. No new run or restart is authorized.
// It does not wait for TERM/KILL cleanup, so the service can close its listeners in parallel.
func (s *Supervisor) BeginShutdown() {
	s.stopOnce.Do(func() {
		close(s.stopping)
		s.life.Close()
		s.input.Close()
		s.descriptors.Close()
	})
}

func (s *Supervisor) Done() <-chan struct{} { return s.done }

func (s *Supervisor) Ready() bool {
	select {
	case <-s.stopping:
		return false
	default:
		return true
	}
}

// Close waits for confirmation. If the reaper itself is stuck, leave the marker for the next start.
func (s *Supervisor) Close() error {
	s.BeginShutdown()
	timer := time.NewTimer(s.stopLimit)
	defer timer.Stop()
	select {
	case <-s.done:
		return s.err
	case <-timer.C:
		_ = s.cmd.Process.Kill()
		return ErrUnconfirmed
	}
}

// Run is a prepared process group, not yet an executed image. Its unique ticket survives a PID
// reuse: a late Release or Stop can never address another run. Wait confirms exit of the whole tree.
type Run struct {
	s          *Supervisor
	ticket     uint64
	pgid       int
	done       chan struct{}
	exit       int
	err        error
	cleaned    bool // published by closing done
	leaderDone chan struct{}
	leader     LeaderExit // published by closing leaderDone, before cleanup is acknowledged
}

type LeaderExit struct {
	Code   int
	Reason string // fixed stop code only if the reaper began stopping a live leader
}

// PrepareRun installs attribution before returning. A handler can durably record start using
// PGID(), then call Release. If it doesn't, the reaper times out and kills the bootstrap unopened.
func (s *Supervisor) PrepareRun(id string, c Command) (*Run, error) {
	r := &Run{s: s, ticket: s.next.Add(1), done: make(chan struct{}), leaderDone: make(chan struct{})}
	s.runsMu.Lock()
	select {
	case <-s.stopping:
		s.runsMu.Unlock()
		return nil, ErrStopped
	default:
	}
	s.runs[r.ticket] = r
	s.runsMu.Unlock()
	m, err := s.call(context.Background(), request{Op: "prepare", RunID: id, Ticket: r.ticket, Command: &c}, prepareReplyWait)
	if err != nil {
		s.finishRun(r.ticket, 0, err, false)
		return nil, err
	}
	r.pgid = m.PID
	return r, nil
}

func (s *Supervisor) reportExit(ticket uint64, exit LeaderExit) {
	s.runsMu.Lock()
	defer s.runsMu.Unlock()
	if r := s.runs[ticket]; r != nil {
		select {
		case <-r.leaderDone:
		default:
			r.leader = exit
			close(r.leaderDone)
		}
	}
}

func (s *Supervisor) finishRun(ticket uint64, exit int, err error, cleaned bool) {
	s.runsMu.Lock()
	defer s.runsMu.Unlock()
	if r := s.runs[ticket]; r != nil {
		r.exit, r.err, r.cleaned = exit, err, cleaned
		close(r.done)
		delete(s.runs, ticket)
	}
}

func (r *Run) PGID() int { return r.pgid }

func (r *Run) Done() <-chan struct{} { return r.done }

func (r *Run) CleanupConfirmed() bool {
	select {
	case <-r.done:
		return r.cleaned
	default:
		return false
	}
}

func (r *Run) LeaderDone() <-chan struct{} { return r.leaderDone }

func (r *Run) LeaderExit() (LeaderExit, bool) {
	select {
	case <-r.leaderDone:
		return r.leader, true
	default:
		return LeaderExit{}, false
	}
}

func (r *Run) Release() error { return r.ReleaseWithReceipt("") }

// ReleaseWithReceipt acknowledges exec only after the reaper syncs the matching receipt.
// ErrTimeout is inconclusive; don't retry release or use it as evidence of cleanup.
func (r *Run) ReleaseWithReceipt(permit string) error {
	_, err := r.s.call(context.Background(), request{Op: "release", Ticket: r.ticket, Receipt: permit}, releaseReplyWait)
	return err
}

func (r *Run) Stop() error { return r.StopWithReason("stopped") }

// StopWithReason requests cleanup. Neither an acknowledgement nor a timeout confirms
// the run has stopped; Wait and CleanupConfirmed report the outcome independently.
func (r *Run) StopWithReason(reason string) error {
	_, err := r.s.call(context.Background(), request{Op: "stop", Ticket: r.ticket, Reason: reason}, stopReplyWait)
	return err
}

func (r *Run) Wait(ctx context.Context) (exit int, err error) {
	select {
	case <-r.done:
		return r.exit, r.err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}
