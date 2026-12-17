package approval

import "time"

// ApprovalWindowStatus reports the live grant, not whether it covers any given proposal.
type ApprovalWindowStatus struct {
	Open     bool   `json:"open"`
	NotAfter string `json:"not_after,omitempty"`
}

func (j *Journal) windowSummary() ApprovalWindowStatus {
	if w := j.window; w != nil {
		return ApprovalWindowStatus{Open: true, NotAfter: w.NotAfter}
	}
	return ApprovalWindowStatus{}
}

func (j *Journal) awaitingPasskey(s *proposalState, at, steady time.Time) bool {
	if j.windowCoversPermit(s, at) && !j.windowPermitsFull(at) {
		return false // approve-all allows it shortly, with no click (DEC-124)
	}
	w := j.windowStatus(s, steady)
	return s.IndividuallyApprovable() && (!w.Covered || w.RetryFor == 0 && w.NotReady != "" && w.NotReady != WindowStartLimit && w.NotReady != WindowCheckoutBusy)
}

// ActionStatus samples lifecycle and window state together. Window changes do not
// increment proposal versions; a versioned wait still waits on the proposal.
func (j *Journal) ActionStatus(id string, at time.Time) (View, ApprovalWindowStatus, bool, <-chan struct{}, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	steady, err := j.sweepAttention(at)
	if err != nil {
		return View{}, ApprovalWindowStatus{}, false, nil, err
	}
	s := j.states[id]
	if s == nil {
		return View{}, ApprovalWindowStatus{}, false, nil, ErrNotFound
	}
	return j.view(s), j.windowSummary(), j.awaitingPasskey(s, at, steady), j.changed, nil
}

// ActionStatusEntry is one proposal in an ActionStatuses read. Err is ErrNotFound for an unknown ID.
type ActionStatusEntry struct {
	View    View
	Passkey bool
	Err     error
}

// ActionStatuses samples several proposals, the window and the change signal under one lock, so every
// entry describes the same journal state and any later change closes the returned channel.
func (j *Journal) ActionStatuses(ids []string, at time.Time) ([]ActionStatusEntry, ApprovalWindowStatus, <-chan struct{}) {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]ActionStatusEntry, len(ids))
	steady, err := j.sweepAttention(at)
	if err != nil {
		for i := range out {
			out[i].Err = err
		}
		return out, ApprovalWindowStatus{}, j.changed
	}
	for i, id := range ids {
		s := j.states[id]
		if s == nil {
			out[i].Err = ErrNotFound
			continue
		}
		out[i] = ActionStatusEntry{View: j.view(s), Passkey: j.awaitingPasskey(s, at, steady)}
	}
	return out, j.windowSummary(), j.changed
}

// PendingReview is the metadata-only projection shared by status and desktop notices.
type PendingReview struct {
	ID         string
	Type       Action
	Status     string
	ProposedAt time.Time
	Passkey    bool
}

type ApprovalAttention struct {
	Pending    []PendingReview // proposal order
	Window     ApprovalWindowStatus
	WindowSeq  int64
	WindowUses int
	LastEnd    WindowEvent
}

func (j *Journal) Attention(at time.Time) (ApprovalAttention, <-chan struct{}, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	steady, err := j.sweepAttention(at)
	if err != nil {
		return ApprovalAttention{}, nil, err
	}
	out := ApprovalAttention{Window: j.windowSummary()}
	if w := j.window; w != nil {
		out.WindowSeq, out.WindowUses = w.Sequence, w.Uses
	}
	if n := len(j.windowEvents); n != 0 && j.windowEvents[n-1].End != "" {
		out.LastEnd = j.windowEvents[n-1]
	}
	for _, s := range ordered(j.active) {
		if s.IndividuallyApprovable() {
			out.Pending = append(out.Pending, PendingReview{s.ID, s.Type, s.Status, s.ProposedAt, j.awaitingPasskey(s, at, steady)})
		}
	}
	return out, j.changed, nil
}

func (j *Journal) sweepAttention(at time.Time) (time.Time, error) {
	wall, steady, err := j.sweepWindowClock(at)
	if err != nil {
		return steady, err
	}
	return steady, j.sweep(wall)
}
