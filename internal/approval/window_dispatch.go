package approval

import (
	"reflect"
	"time"
)

const WindowTripwire WindowEnd = "tripwire"
const WindowStartLimit = "start_limit"

var bootSessionID = pattern(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

type runStartHistory struct {
	latest  int64
	unknown bool
}

func (h *runStartHistory) record(ms int64) {
	if ms <= 0 {
		h.unknown = true
	}
	h.latest = max(h.latest, ms)
}

func (h runStartHistory) sinceBoot(boot time.Time) bool {
	return h.unknown || h.latest != 0 && (boot.IsZero() || !time.UnixMilli(h.latest).Before(boot.Add(-10*time.Minute)))
}

func (j *Journal) recordRunStart(ms int64) {
	j.runStarts.record(ms)
	if j.coalitionBootUnknown {
		j.unknownBootRunStarts.record(ms)
	}
}

// RunStartedThisBoot is used only to decide whether a missing coalition history is safe.
func (j *Journal) RunStartedThisBoot(boot time.Time) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return !j.healthy() || j.runStarts.sinceBoot(boot)
}

// CheckWindowCoalitionHistory durably remembers an instance that could not register its coalition,
// before it may launch any children. Once the boot can be read, scope any unknown-boot mark
// using starts since that mark, then retire it.
func (j *Journal) CheckWindowCoalitionHistory(boot string, tracked bool, bootTime, at time.Time) (bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() {
		return true, ErrJournalIO
	}
	if boot != "" && !bootSessionID.matches(boot) {
		return true, ErrStale
	}
	if boot == "" {
		if j.coalitionBootUnknown {
			return true, nil
		}
		return true, j.commit(frame{Kind: "window_coalition_untracked", At: at.UnixMilli()})
	}
	blocked := j.untrackedCoalitionBoots[boot]
	if !blocked && (!tracked || j.coalitionBootUnknown && j.unknownBootRunStarts.sinceBoot(bootTime)) {
		if err := j.commit(frame{Kind: "window_coalition_untracked", At: at.UnixMilli(), Note: boot}); err != nil {
			return true, err
		}
		blocked = true
	}
	if j.coalitionBootUnknown {
		if err := j.commit(frame{Kind: "window_coalition_boot_read", At: at.UnixMilli()}); err != nil {
			return true, err
		}
	}
	return blocked, nil
}

// WindowStatus is a display snapshot. It grants nothing.
type WindowStatus struct {
	Covered          bool
	Reason, NotReady string
	OpenedAt         time.Time
	Sequence         int64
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
	case !s.Type.WindowEligible():
		return WindowStatus{Reason: "individual_approval_required"}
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
		return WindowStatus{Covered: true, NotReady: s.windowNotReady, OpenedAt: j.window.openedAt, Sequence: j.window.Sequence}
	}
}

func windowEvidence(s *proposalState) bool {
	p := s.Peer.Window
	return s.Type.WindowEligible() && !s.ApprovalRequired && s.Peer.RunID == "" && p != nil && p.Reason == "" && p.HoldsConnection &&
		p.PID > 0 && p.UniqueID != 0 && p.PIDVersion != 0 && p.AuditSession >= 100000 && p.AuditSession != ^uint32(0) && p.AuditSession == p.ServiceSession &&
		p.Coalitions[0] != 0 && p.Coalitions[1] != 0 && p.ServiceCoalitions[0] != 0 && p.ServiceCoalitions[1] != 0 &&
		p.Coalitions[0] != p.ServiceCoalitions[0] && p.Coalitions[1] != p.ServiceCoalitions[1]
}

func (j *Journal) WindowRequest(id string, at time.Time) (View, WindowStatus, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	wall, _, err := j.sweepWindowClock(at)
	if err != nil {
		return View{}, WindowStatus{}, err
	}
	if err := j.sweep(wall); err != nil {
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
	j.markWindowNotReady(j.states[id], reason)
}

func (j *Journal) markWindowNotReady(s *proposalState, reason string) {
	if s.windowNotReady != reason {
		s.windowNotReady = reason
		j.notify()
	}
}

// RetryWindowDispatch is called after the browser authorizes Try again. It
// requeues only covered requests; a rate-limited request is already queued.
func (j *Journal) RetryWindowDispatch(id string, at time.Time) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.sweepWindows(at) == nil && j.windowStatus(j.states[id]).Covered && j.states[id].windowNotReady != WindowStartLimit {
		j.markWindowNotReady(j.states[id], "")
	}
}

// NextWindowDispatch selects the oldest covered request that has not failed
// preflight, including requests held by the rolling start limit. The journal
// doubles as the bounded queue, so coalesced wake-ups cannot lose proposals.
func (j *Journal) NextWindowDispatch(at time.Time) (string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	wall, _, err := j.sweepWindowClock(at)
	if err != nil {
		return "", err
	}
	if j.stopping || j.window == nil {
		return "", nil
	}
	if err := j.sweep(wall); err != nil {
		return "", err
	}
	soft, _ := j.windowLimits.full(j.steadyNow())
	for _, s := range ordered(j.active) {
		if w := j.windowStatus(s); !w.Covered || wall.Before(s.ProposedAt) || w.NotReady != "" && w.NotReady != WindowStartLimit {
			continue
		}
		if !soft {
			return s.ID, nil
		}
		// Don't spend provider reads while we already know there is no slot.
		j.markWindowNotReady(s, WindowStartLimit)
	}
	return "", nil
}

func (j *Journal) LastWindowEnd(at time.Time) (WindowEvent, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	wall, _, err := j.sweepWindowClock(at)
	if err != nil || j.window != nil || len(j.windowEvents) == 0 {
		return WindowEvent{}, false
	}
	e := j.windowEvents[len(j.windowEvents)-1]
	return e, e.End != "" && !wall.Before(e.At) && wall.Sub(e.At) < 24*time.Hour
}

// BeginWindowDispatch obtains the one-dispatch credential and commits approval and start together.
// acquire must not perform I/O or call the journal. The caller clears any acquired Secret even on error.
func (j *Journal) BeginWindowDispatch(f Frozen, at time.Time, acquire func() bool) (View, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.stopping {
		return View{}, ErrStopping
	}
	wall, _, err := j.sweepWindowClock(at)
	if err != nil {
		return View{}, err
	}
	at = wall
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
	soft, hard := j.windowLimits.full(now)
	if hard {
		if err := j.endWindows(WindowTripwire, at); err != nil {
			return View{}, err
		}
		return View{}, Refusal{Code: "tripwire"}
	}
	if soft {
		j.markWindowNotReady(s, WindowStartLimit)
		return View{}, Refusal{Code: WindowStartLimit}
	}
	if !acquire() {
		return View{}, Refusal{Code: "credential_unavailable"}
	}
	wall, steady := j.sampleWindowClock(at)
	if w.expired(wall, steady) {
		if err := j.endWindows(WindowExpired, wall); err != nil {
			return View{}, err
		}
		return View{}, ErrStale
	}
	if !wall.Before(s.ExpiresAt) || wall.Before(s.ProposedAt) {
		return View{}, ErrStale
	}
	start := startFrame(s)
	e := frame{Kind: "window_dispatch", ID: s.ID, Frozen: &bound, WindowSeq: w.Sequence, StartNonce: j.hooks.nonce(), SlackOperation: start.SlackOperation}
	if s.WhenReady() {
		e.Kind, e.StartNonce = "window_waiting", ""
	}
	now = j.steadyNow() // charge at the durable start boundary, after credential preparation
	if clock := j.windowLimits.uptime; clock != nil {
		if up, ok := clock(); ok && up > 0 {
			e.LimitBoot, e.LimitUptime = j.windowLimits.boot, up
		}
	}
	if !s.WhenReady() && !replayNonce.matches(e.StartNonce) {
		return View{}, ErrJournalIO
	}
	if err := j.action(e, wall); err != nil {
		return View{}, err
	}
	j.windowLimits.starts = append(j.windowLimits.starts, now)
	return s.snapshot(), nil
}

// One physical CRC frame yields approval and (for an ordinary dispatch) start.
func (j *Journal) foldWindowDispatch(e frame) bool {
	s, w := j.states[e.ID], j.window
	at := time.UnixMilli(e.At)
	if w == nil || s == nil || e.WindowSeq != w.Sequence || !windowEvidence(s) || s.Peer.Window.Sequence != w.Sequence ||
		s.proposedSeq <= w.Sequence || s.Status != "pending" || s.ProposedAt.Before(w.openedAt.Truncate(time.Millisecond)) || at.Before(s.ProposedAt) ||
		!at.Before(s.ExpiresAt) || at.After(w.Expiry()) || e.Seq != j.lastSeq+1 || !replayNonce.matches(e.Nonce) ||
		s.WhenReady() != (e.Kind == "window_waiting") || s.WhenReady() && e.StartNonce != "" || !s.WhenReady() && !replayNonce.matches(e.StartNonce) || e.Gates != nil ||
		e.Frozen == nil || e.Frozen.ID != s.ID || e.Frozen.Version != s.Version || !e.Frozen.MergeEvidence.valid(s.Type) || e.Frozen.OriginalModel != "" ||
		s.Type == Run && (text(e.Frozen.Params, "model") != text(s.Params, "model") || text(e.Frozen.Destination, "checkout_id") == "") ||
		(s.Type == Post && !slackOperation.matches(e.SlackOperation)) || (s.Type != Post && e.SlackOperation != "") ||
		len(e.CredentialID) != 0 || len(e.BatchChallenge) != 0 || e.Runner != nil || e.WindowPart || e.Window != nil ||
		(e.LimitBoot != "" || e.LimitUptime != 0) && (!bootSessionID.matches(e.LimitBoot) || e.LimitUptime <= 0) {
		return false
	}
	j.frameIndex-- // fold approval, but count only the one physical frame
	if !j.foldFrame(frame{Kind: "approved", ID: e.ID, Seq: e.Seq, At: e.At, Nonce: e.Nonce, Frozen: e.Frozen, WindowSeq: e.WindowSeq}, true) {
		return false
	}
	if !s.WhenReady() {
		j.frameIndex--
		if !j.fold(frame{Kind: "started", ID: e.ID, Seq: e.Seq + 1, At: e.At, Nonce: e.StartNonce, SlackOperation: e.SlackOperation}) {
			return false
		}
	}
	w.Uses++
	j.windowLimits.record(e.LimitBoot, e.LimitUptime)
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
