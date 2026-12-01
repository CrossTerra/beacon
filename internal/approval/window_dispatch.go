package approval

import (
	"reflect"
	"slices"
	"time"
)

const WindowTripwire WindowEnd = "tripwire"

var bootSessionID = pattern(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

// CheckWindowCoalitionHistory durably remembers an instance that could not register its coalition,
// before it may launch any children. An unreadable boot ID cannot be retired by a guessed reboot.
func (j *Journal) CheckWindowCoalitionHistory(boot string, tracked bool, at time.Time) (bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() {
		return true, ErrJournalIO
	}
	if boot != "" && !bootSessionID.matches(boot) {
		return true, ErrStale
	}
	blocked := j.untrackedCoalitionBoots[""] || j.untrackedCoalitionBoots[boot]
	if !tracked && !blocked {
		return true, j.commit(frame{Kind: "window_coalition_untracked", At: at.UnixMilli(), Note: boot})
	}
	return blocked, nil
}

// WindowStatus is a display snapshot. It grants nothing.
type WindowStatus struct {
	Covered          bool
	Reason, NotReady string
}
type WindowEvent struct {
	Seq int64
	At  time.Time
	End WindowEnd
}

func (j *Journal) windowStatus(s *proposalState) WindowStatus {
	if j.window == nil || s == nil || s.Status != "pending" {
		return WindowStatus{}
	}
	switch {
	case s.ApprovalRequired:
		return WindowStatus{Reason: "asked"}
	case s.Peer.RunID != "":
		return WindowStatus{Reason: "run"}
	case s.Peer.Window != nil && s.Peer.Window.Reason != "":
		return WindowStatus{Reason: s.Peer.Window.Reason}
	case s.Peer.Window == nil || s.Peer.Window.Sequence != j.window.Sequence || s.proposedSeq <= j.window.Sequence || s.ProposedAt.Before(j.window.openedAt.Truncate(time.Millisecond)):
		return WindowStatus{Reason: "before_open"}
	case s.Type != Run && !j.window.bindings[s.Type]:
		return WindowStatus{Reason: "binding_unavailable"}
	case !windowEvidence(s):
		return WindowStatus{Reason: "audit_unavailable"}
	default:
		return WindowStatus{Covered: true, NotReady: s.windowNotReady}
	}
}

func windowEvidence(s *proposalState) bool {
	p := s.Peer.Window
	return !s.ApprovalRequired && s.Peer.RunID == "" && p != nil && p.Reason == "" && p.HoldsConnection &&
		p.PID > 0 && p.UniqueID != 0 && p.PIDVersion != 0 && p.AuditSession >= 100000 && p.AuditSession != ^uint32(0) && p.AuditSession == p.ServiceSession &&
		p.Coalitions[0] != 0 && p.Coalitions[1] != 0 && p.ServiceCoalitions[0] != 0 && p.ServiceCoalitions[1] != 0 &&
		p.Coalitions[0] != p.ServiceCoalitions[0] && p.Coalitions[1] != p.ServiceCoalitions[1]
}

func (j *Journal) WindowRequest(id string, at time.Time) (View, WindowStatus, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.sweepWindows(at); err != nil {
		return View{}, WindowStatus{}, err
	}
	if err := j.sweep(at); err != nil {
		return View{}, WindowStatus{}, err
	}
	s := j.states[id]
	if s == nil {
		return View{}, WindowStatus{}, ErrNotFound
	}
	return s.snapshot(), j.windowStatus(s), nil
}

func (j *Journal) MarkWindowNotReady(id, reason string, at time.Time) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.sweepWindows(at) != nil || !j.windowStatus(j.states[id]).Covered {
		return
	}
	j.states[id].windowNotReady = reason
	j.notify()
}

func (j *Journal) LastWindowEnd(at time.Time) (WindowEvent, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.sweepWindows(at) != nil || j.window != nil || len(j.windowEvents) == 0 {
		return WindowEvent{}, false
	}
	e := j.windowEvents[len(j.windowEvents)-1]
	return e, e.End != "" && !at.Before(e.At) && at.Sub(e.At) < 24*time.Hour
}

// BeginWindowDispatch obtains the one-dispatch credential and commits approval and start together.
// acquire must not perform I/O or call the journal. The caller clears any acquired Secret even on error.
func (j *Journal) BeginWindowDispatch(f Frozen, at time.Time, acquire func() bool) (View, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.stopping {
		return View{}, ErrStopping
	}
	if err := j.sweepWindows(at); err != nil {
		return View{}, err
	}
	s := j.states[f.ID]
	if !j.windowStatus(s).Covered || !at.Before(s.ExpiresAt) || at.Before(s.ProposedAt) {
		return View{}, ErrStale
	}
	bound, err := freezeApproval(s.Proposal, f.Binding, "", f.MergeEvidence)
	if err != nil || !reflect.DeepEqual(bound, f) {
		return View{}, ErrStale
	}
	w := j.window
	now := j.steadyNow()
	w.starts = slices.DeleteFunc(w.starts, func(v time.Time) bool { return now.Sub(v) >= time.Hour })
	minute := 0
	for _, t := range w.starts {
		if now.Sub(t) < time.Minute {
			minute++
		}
	}
	if len(w.starts) >= 10 || minute >= 5 {
		if err := j.endWindows(WindowTripwire, at); err != nil {
			return View{}, err
		}
		return View{}, Refusal{Code: "tripwire"}
	}
	if !acquire() {
		return View{}, Refusal{Code: "credential_unavailable"}
	}
	start := startFrame(s)
	e := frame{Kind: "window_dispatch", ID: s.ID, Frozen: &bound, WindowSeq: w.Sequence, StartNonce: j.hooks.nonce(), SlackOperation: start.SlackOperation}
	if !replayNonce.matches(e.StartNonce) {
		return View{}, ErrJournalIO
	}
	if err := j.action(e, at); err != nil {
		return View{}, err
	}
	w.starts = append(w.starts, now)
	return s.snapshot(), nil
}

// One physical CRC frame yields two ordered Signal records. A torn frame authorizes neither.
func (j *Journal) foldWindowDispatch(e frame) bool {
	s, w := j.states[e.ID], j.window
	at := time.UnixMilli(e.At)
	if w == nil || s == nil || e.WindowSeq != w.Sequence || !windowEvidence(s) || s.Peer.Window.Sequence != w.Sequence ||
		s.proposedSeq <= w.Sequence || s.Status != "pending" || s.ProposedAt.Before(w.openedAt.Truncate(time.Millisecond)) || at.Before(s.ProposedAt) ||
		!at.Before(s.ExpiresAt) || at.After(w.Expiry()) || e.Seq != j.lastSeq+1 || !replayNonce.matches(e.Nonce) || !replayNonce.matches(e.StartNonce) ||
		e.Frozen == nil || e.Frozen.ID != s.ID || e.Frozen.Version != s.Version || !e.Frozen.MergeEvidence.valid(s.Type) || e.Frozen.OriginalModel != "" ||
		s.Type == Run && (text(e.Frozen.Params, "model") != text(s.Params, "model") || text(e.Frozen.Destination, "checkout_id") == "") ||
		(s.Type == Post && !slackOperation.matches(e.SlackOperation)) || (s.Type != Post && e.SlackOperation != "") ||
		len(e.CredentialID) != 0 || len(e.BatchChallenge) != 0 || e.Runner != nil || e.WindowPart || e.Window != nil {
		return false
	}
	j.frameIndex -= 2 // fold the two transitions, but count only the one physical frame
	if !j.fold(frame{Kind: "approved", ID: e.ID, Seq: e.Seq, At: e.At, Nonce: e.Nonce, Frozen: e.Frozen, WindowSeq: e.WindowSeq}) ||
		!j.fold(frame{Kind: "started", ID: e.ID, Seq: e.Seq + 1, At: e.At, Nonce: e.StartNonce, SlackOperation: e.SlackOperation}) {
		return false
	}
	w.Uses++
	return true
}

func (j *Journal) WindowFeed(through int64) []WindowEvent {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []WindowEvent
	for _, e := range j.windowEvents {
		if e.Seq <= through {
			out = append(out, e)
		}
	}
	return out
}
