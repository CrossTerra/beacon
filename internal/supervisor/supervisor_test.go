package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/statefile"
)

type wireFixture struct {
	t       *testing.T
	s       *Supervisor
	input   *bufio.Scanner
	replies *os.File
	logs    *bytes.Buffer
}

func newWireFixture(t *testing.T) wireFixture {
	t.Helper()
	pipe := func() (*os.File, *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(); w.Close() })
		return r, w
	}
	input, writer := pipe()
	reply, replies := pipe()
	_, life := pipe()
	_, descriptors := pipe()
	var logs bytes.Buffer
	s := &Supervisor{input: writer, life: life, descriptors: descriptors, diagnostics: &logs, replyCeiling: reaperReplyCeiling,
		stopping: make(chan struct{}), wireSlot: make(chan struct{}, 1), runs: make(map[uint64]*Run)}
	done := make(chan struct{})
	go func() {
		_ = s.readReplies(reply)
		s.BeginShutdown()
		close(done)
	}()
	t.Cleanup(func() { replies.Close(); <-done })
	if err := input.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return wireFixture{t, s, wireScanner(input), replies, &logs}
}

func (f wireFixture) call(r request, wait time.Duration) (<-chan error, request) {
	f.t.Helper()
	result := make(chan error, 1)
	go func() {
		_, err := f.s.call(f.t.Context(), r, wait)
		result <- err
	}()
	var issued request
	if !f.input.Scan() || json.Unmarshal(f.input.Bytes(), &issued) != nil {
		f.t.Fatalf("missing request %s: %v", r.Op, f.input.Err())
	}
	return result, issued
}

func (f wireFixture) reply(m message) {
	f.t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := wireWrite(f.replies, b, time.Now().Add(time.Second)); err != nil {
		f.t.Fatal(err)
	}
}

func TestLateAttributionReplyCannotAuthorizeAnotherPeer(t *testing.T) {
	f := newWireFixture(t)
	first, r1 := f.call(request{Op: "attribute", PID: 1}, 100*time.Millisecond)
	if err := <-first; !errors.Is(err, ErrTimeout) || !f.s.Ready() {
		t.Fatalf("first attribution = %v, ready = %t", err, f.s.Ready())
	}
	if _, err := f.s.call(t.Context(), request{Op: "attribute", PID: 2}, 30*time.Millisecond); !errors.Is(err, ErrTimeout) || !f.s.Ready() {
		t.Fatalf("busy reaper was not left intact: %v", err)
	}
	f.reply(message{Seq: r1.Seq}) // this peer was verified to be unattributed
	second, r2 := f.call(request{Op: "attribute", PID: 3}, 3*time.Second)
	if r1.Seq == 0 || r2.Seq != r1.Seq+1 {
		t.Fatalf("bad request sequences: %d, %d", r1.Seq, r2.Seq)
	}
	if r2.PID != 3 {
		t.Fatal("sent a new request while the prior one was unanswered")
	}
	f.reply(message{Seq: r2.Seq, Error: codeAttribute})
	if err := <-second; !errors.Is(err, errUnreadablePeer) || !f.s.Ready() {
		t.Fatalf("second attribution = %v, ready = %t", err, f.s.Ready())
	}
	if got := f.logs.String(); got != "reaper_timeout op=attribute\nreaper_timeout op=attribute\n" {
		t.Fatalf("diagnostics = %q", got)
	}
}

func TestUnansweredRunRequestsDoNotConfirmCleanup(t *testing.T) {
	f := newWireFixture(t)
	run := &Run{s: f.s, ticket: 7, done: make(chan struct{}), leaderDone: make(chan struct{})}
	f.s.runs[run.ticket] = run
	// Model a release that could already have passed its permit and a stop the caller
	// could not verify. Neither reply, late or otherwise, is a cleanup notification.
	release, r1 := f.call(request{Op: "release", Ticket: run.ticket, Until: time.Now().Add(50 * time.Millisecond).UnixNano()}, 100*time.Millisecond)
	if err := <-release; !errors.Is(err, ErrTimeout) {
		t.Fatalf("release = %v", err)
	}
	f.reply(message{Seq: r1.Seq})
	stop, r2 := f.call(request{Op: "stop", Ticket: run.ticket}, 100*time.Millisecond)
	if err := <-stop; !errors.Is(err, ErrTimeout) {
		t.Fatalf("stop = %v", err)
	}
	f.reply(message{Seq: r2.Seq})
	check, r3 := f.call(request{Op: "attribute", PID: 3}, 3*time.Second)
	f.reply(message{Seq: r3.Seq})
	if err := <-check; err != nil || !f.s.Ready() || run.CleanupConfirmed() {
		t.Fatalf("attribution = %v, ready = %t, cleanup confirmed = %t", err, f.s.Ready(), run.CleanupConfirmed())
	}
	f.reply(message{Exited: run.ticket, Exit: 143, Reason: "stopped"})
	f.reply(message{Finished: run.ticket, Exit: 143, Cleaned: true})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if code, err := run.Wait(ctx); code != 143 || err != nil || !run.CleanupConfirmed() {
		t.Fatalf("run result = (%d, %v), cleanup confirmed = %t", code, err, run.CleanupConfirmed())
	}
	if got := f.logs.String(); got != "reaper_timeout op=release\nreaper_timeout op=stop\n" {
		t.Fatalf("diagnostics = %q", got)
	}
}

func TestWedgedReaperExceedsReplyCeiling(t *testing.T) {
	f := newWireFixture(t)
	f.s.replyCeiling = 400 * time.Millisecond
	result, _ := f.call(request{Op: "attribute", PID: 1}, 75*time.Millisecond)
	if err := <-result; !errors.Is(err, ErrTimeout) {
		t.Fatalf("first call: %v", err)
	}
	select {
	case <-f.s.stopping:
	case <-time.After(5 * time.Second):
		t.Fatal("unanswered request never failed supervision closed")
	}
	if got := f.logs.String(); got != "reaper_timeout op=attribute\nreaper_unresponsive op=attribute\n" || !f.s.wireFailed.Load() {
		t.Fatalf("unexpected watchdog result: %q", got)
	}
}

func TestBadReplyFailsClosed(t *testing.T) {
	for _, tc := range []struct{ name, raw string }{
		{"unissued sequence", "{\"Seq\":2}\n"},
		{"unknown field", "{\"Seq\":1,\"Bogus\":true}\n"},
		{"wrong reply shape", "{\"Seq\":1,\"PID\":123}\n"},
		{"EOF inside frame", "{\"Seq\":1}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWireFixture(t)
			result, _ := f.call(request{Op: "attribute", PID: 1}, 3*time.Second)
			if _, err := f.replies.WriteString(tc.raw); err != nil {
				t.Fatal(err)
			}
			f.replies.Close()
			if err := <-result; !errors.Is(err, ErrReaper) || f.s.Ready() {
				t.Fatalf("attribution = %v, ready = %t", err, f.s.Ready())
			}
		})
	}
}

// Bounds for waitStopped: how long the kernel may take to report the reaper
// stopped, and how often to ask.
const (
	reaperStopWait = 5 * time.Second
	reaperStopPoll = time.Millisecond
)

func TestWedgedReaperEventuallyExits(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("supervisor refuses to run as root")
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := statefile.PrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	lock, err := statefile.LockInstance(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer statefile.CloseInstance(dir, lock)
	s, err := Open(t.Context(), dir, lock, Options{AttributeWait: 75 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	s.replyCeiling, s.stopLimit = 400*time.Millisecond, 400*time.Millisecond
	defer s.Close()
	if err := s.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	// kill returns before every reaper thread has stopped; one still running
	// could answer the call below. Wait for the kernel's stop report.
	waitStopped(t, s.cmd.Process.Pid)
	if _, err := s.Attribute(os.Getpid()); !errors.Is(err, ErrTimeout) {
		t.Fatalf("first call: %v", err)
	}
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("wedged reaper outlived bounded shutdown")
	}
	if err := s.Close(); !errors.Is(err, ErrReaper) || s.Ready() {
		t.Fatalf("closure = %v, ready = %t", err, s.Ready())
	}
	if _, err := os.Stat(filepath.Join(dir, "supervisor.session")); err != nil {
		t.Fatalf("wedged reaper did not retain its recovery marker: %v", err)
	}
}

func TestUnexpectedReaperExitFailsClosed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("supervisor refuses to run as root")
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := statefile.PrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	lock, err := statefile.LockInstance(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer statefile.CloseInstance(dir, lock)
	var logs bytes.Buffer
	s, err := Open(t.Context(), dir, lock, Options{Diagnostics: &logs})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("reaper death did not reach the supervisor")
	}
	if err := s.Close(); !errors.Is(err, ErrReaper) || s.Ready() {
		t.Fatalf("closure = %v, ready = %t", err, s.Ready())
	}
	if got := logs.String(); got != "reaper_exit code=137\n" {
		t.Fatalf("diagnostics = %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "supervisor.session")); err != nil {
		t.Fatalf("reaper death did not retain the recovery marker: %v", err)
	}
}
