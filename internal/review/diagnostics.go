package review

import (
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

type passkeyDiagnostics struct {
	log       *log.Logger
	mu        sync.Mutex
	next      map[string]time.Time // only fixed reason codes are keys
	preflight preflightLogLimit
	intake    intakeLogLimit
}

const preflightLinesPerMinute = 10

type preflightLogLimit struct {
	mu      sync.Mutex
	lines   [preflightLinesPerMinute]time.Time // oldest admitted line at next
	next    int
	dropped uint64
}

func (l *preflightLogLimit) take() (uint64, bool) { return l.takeAt(time.Now()) }

func (l *preflightLogLimit) takeAt(at time.Time) (uint64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if at.Sub(l.lines[l.next]) < time.Minute {
		l.dropped++
		return 0, false
	}
	l.lines[l.next] = at
	l.next = (l.next + 1) % len(l.lines)
	dropped := l.dropped
	l.dropped = 0
	return dropped, true
}

// LogPreflight shares the same content-free diagnostic and budget across
// authenticated browser review and eligible standing window attempts.
func (s *Site) LogPreflight(timing *approval.ReviewTiming, ready bool) {
	d := &s.diagnostics
	if d.log == nil {
		return
	}
	dropped, ok := d.preflight.take()
	if !ok {
		return
	}
	// The rate limiter never holds its lock across output.
	line := timing.Line(ready)
	if dropped != 0 {
		d.log.Printf("%s review_preflight_dropped=%d", line, dropped)
	} else {
		d.log.Print(line)
	}
}

// intakeLogLimit keeps socket intake lines from spending review's budget: they have their own ten lines
// per rolling minute, and an identical intake line (same type, outcome and code) is written at most once a
// minute. The next line written for that key reports how many identical lines it coalesced.
type intakeLogLimit struct {
	mu      sync.Mutex
	lines   preflightLogLimit
	last    map[string]time.Time // keys are fixed type, outcome and code tokens
	repeats map[string]uint64
}

func (l *intakeLogLimit) take(key string, at time.Time) (repeats, dropped uint64, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if last, seen := l.last[key]; seen && at.Sub(last) < time.Minute {
		l.repeats[key]++
		return 0, 0, false
	}
	if dropped, ok = l.lines.takeAt(at); !ok {
		return 0, 0, false
	}
	if l.last == nil {
		l.last, l.repeats = make(map[string]time.Time), make(map[string]uint64)
	}
	for k, t := range l.last {
		if at.Sub(t) >= time.Minute && l.repeats[k] == 0 {
			delete(l.last, k) // keep only keys that can still coalesce or report repeats
		}
	}
	l.last[key] = at
	repeats = l.repeats[key]
	delete(l.repeats, key)
	return repeats, dropped, true
}

// LogIntake writes a refused or cancelled socket intake's line under the intake limit, never review's.
func (s *Site) LogIntake(timing *approval.ReviewTiming, ready bool) {
	key := timing.IntakeKey()
	if key == "" {
		s.LogPreflight(timing, ready)
		return
	}
	d := &s.diagnostics
	if d.log == nil {
		return
	}
	repeats, dropped, ok := d.intake.take(key, time.Now())
	if !ok {
		return
	}
	line := timing.Line(ready)
	if dropped != 0 {
		line += fmt.Sprintf(" intake_dropped=%d", dropped)
	}
	if repeats != 0 {
		line += fmt.Sprintf(" intake_repeats=%d", repeats)
	}
	d.log.Print(line)
}

// SetDiagnostics configures the local service log before serving requests.
func (s *Site) SetDiagnostics(w io.Writer) {
	if w != nil {
		s.diagnostics = passkeyDiagnostics{log: log.New(w, "", 0), next: make(map[string]time.Time)}
		s.sessionLog = s.diagnostics.log
	}
}

// Browser reports are hints, not proof of what happened. They have no session, do not
// touch enrollment, and are checked against the canonical origin just like registration.
func (s *Site) registrationReport(w http.ResponseWriter, r *http.Request) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "text/plain" || r.URL.RawQuery != "" {
		http.Error(w, "report refused", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64))
	if err != nil || len(body) == 0 {
		http.Error(w, "report refused", http.StatusBadRequest)
		return
	}
	reason := "other"
	switch string(body) {
	case "NotAllowedError", "InvalidStateError", "SecurityError", "NotSupportedError",
		"AbortError", "ConstraintError", "UnknownError", "TypeError", "prf_unavailable", "prf_missing", "webauthn_unavailable":
		reason = string(body)
	}
	s.registrationFailure(reason)
	w.WriteHeader(http.StatusNoContent)
}

// Only fixed codes from registration or the allow-list above reach this writer.
func (s *Site) registrationFailure(reason string) {
	d := &s.diagnostics
	if d.log == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	at := s.now()
	if !at.Before(d.next[reason]) {
		d.next[reason] = at.Add(time.Second)
		d.log.Printf("passkey.register.failed reason=%s", reason)
	}
}
