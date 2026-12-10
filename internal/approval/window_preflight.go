package approval

import (
	"errors"
	"time"
)

const (
	MinWindowPreflightRetrySeconds     = 15
	MaxWindowPreflightRetrySeconds     = 300
	DefaultWindowPreflightRetrySeconds = MaxWindowPreflightRetrySeconds
)

const WindowPreflightReadTimeout = "preflight_timeout"

// ErrWindowPreflightDeadline identifies the local deadline on a standing recheck,
// not a provider refusal or a credential failure.
var ErrWindowPreflightDeadline = errors.New("window preflight deadline")

// MergeabilityPending qualifies a not_mergeable refusal with positive evidence
// of recomputation. It never makes the merge eligible to start.
type MergeabilityPending struct{ Refusal }

func (e MergeabilityPending) Unwrap() error { return e.Refusal }

// WindowPreflightRefusal defaults to final, including for unrecognized errors.
func WindowPreflightRefusal(err error) (code string, transient bool) {
	var r Refusal
	if errors.As(err, &r) && ValidPreflightCode(r.Code) {
		var pending MergeabilityPending
		return r.Code, errors.Is(err, ErrReadSlotBusy) || r.Code == "mergeability_unknown" ||
			r.Code == "not_mergeable" && errors.As(err, &pending)
	}
	if errors.Is(err, ErrStale) {
		return "stale", false
	}
	return "unavailable", false
}

type windowPreflightRetry struct {
	deadline, next time.Time
	wallLead       time.Duration // observed sleep/clock lead when the first refusal was recorded
	step           int
}

func (r windowPreflightRetry) remaining(steady time.Time, w *approvalWindow) time.Duration {
	if r.deadline.IsZero() {
		return 0
	}
	return max(0, r.deadline.Sub(steady)-(w.wallLead-r.wallLead))
}

// SetWindowPreflightRetrySeconds sets the total automatic retry time at startup.
// Zero disables automatic retries; all refusals then fall back immediately.
func (j *Journal) SetWindowPreflightRetrySeconds(seconds int) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !ValidWindowPreflightRetrySeconds(seconds) || j.window != nil {
		return ErrStale
	}
	j.windowRetryLimit = time.Duration(seconds) * time.Second
	return nil
}

func ValidWindowPreflightRetrySeconds(seconds int) bool {
	return seconds == 0 || seconds >= MinWindowPreflightRetrySeconds && seconds <= MaxWindowPreflightRetrySeconds
}

// WindowRetryChanges returns nil once the retry loses its grant or proposal.
// The caller can cancel provider reads when a journal transition revokes them.
func (j *Journal) WindowRetryChanges(id string, seq int64) <-chan struct{} {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.states[id]
	if j.stopping || !j.healthy() || s == nil || s.Status != "pending" || j.window == nil || j.window.Sequence != seq {
		return nil
	}
	return j.changed
}

// RecordWindowPreflight records a local refusal or the result of a retry. An empty
// reason marks a successful or superseded preflight without replacing the last
// refusal. The schedule is memory-only and cannot be restored from the audit.
func (j *Journal) RecordWindowPreflight(id string, attempt WindowStatus, code string, transient bool, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	wall, steady, err := j.sweepWindowClock(at)
	if err != nil {
		return err
	}
	s := j.states[id]
	if !attempt.Covered || s == nil || s.Peer.Window == nil || s.Peer.Window.Sequence != attempt.Sequence {
		return ErrStale
	}
	current := j.windowStatus(s, steady)
	if !current.Covered || !wall.Before(s.ExpiresAt) || attempt.RetryFor > 0 && current.RetryFor == 0 {
		code = "" // a result after revocation is not a new refusal for the pending proposal
	}
	if code == "" && attempt.RetryFor == 0 {
		return nil
	}
	if code != "" && !ValidPreflightCode(code) {
		return ErrStale
	}
	if err := j.commit(frame{Kind: "window_preflight", ID: id, At: wall.UnixMilli(), Reason: code}); err != nil {
		return err
	}
	if code != "" {
		r := &s.windowRetry
		if !transient || j.windowRetryLimit == 0 {
			*r = windowPreflightRetry{}
		} else {
			if r.deadline.IsZero() {
				r.deadline = steady.Add(j.windowRetryLimit)
				r.wallLead = j.window.wallLead
			}
			r.next = steady.Add(15 * time.Second << r.step)
			r.step = min(r.step+1, 2)
		}
		s.windowNotReady = code
		j.notify()
	}
	return nil
}

func (j *Journal) foldWindowPreflight(e frame, s *proposalState) bool {
	if s == nil || !windowEvidence(s) || e.Seq != 0 || e.Nonce != "" || e.Reason != "" && !ValidPreflightCode(e.Reason) {
		return false
	}
	if e.Reason != "" {
		if j.window == nil || s.Peer.Window.Sequence != j.window.Sequence || s.Status != "pending" {
			return false
		}
		s.WindowPreflightCode = e.Reason
	}
	return true
}
