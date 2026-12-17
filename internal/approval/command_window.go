package approval

import (
	"reflect"
	"time"
)

// Approve-all's own limits for command permits (DEC-123). Above either, a permit waits for the person as
// before; the window stays open. Provider writes keep the window's start limits.
const (
	WindowPermitsPerMinute = 30
	WindowPermitsPerHour   = 600
)

// windowCoversPermit reports whether the open approve-all window allows this permit without a click: a
// pending permit, from any peer, proposed at or after the window opened (DEC-123).
func (j *Journal) windowCoversPermit(s *proposalState, at time.Time) bool {
	w := j.window
	return w != nil && s != nil && s.Type == CommandPermit && s.Status == "pending" &&
		!s.ProposedAt.Before(w.openedAt.Truncate(time.Millisecond)) && j.clickWindowOpen(w.Sequence, at) &&
		at.Before(s.ExpiresAt) && !at.Before(s.ProposedAt)
}

func (j *Journal) windowPermitsFull(at time.Time) bool {
	minute, hour := 0, 0
	for _, t := range j.windowPermits {
		if d := at.Sub(t); d < time.Hour && d >= -time.Minute {
			hour++
			if d < time.Minute {
				minute++
			}
		}
	}
	return minute >= WindowPermitsPerMinute || hour >= WindowPermitsPerHour
}

// NextWindowPermit returns the oldest pending permit the open approve-all window allows, and the window,
// or "" when there is none or approve-all's permit limits are reached.
func (j *Journal) NextWindowPermit(at time.Time) (string, int64, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.isStopping() || j.window == nil {
		return "", 0, nil
	}
	if err := j.sweepWindows(at); err != nil {
		return "", 0, err
	}
	if err := j.sweep(at); err != nil {
		return "", 0, err
	}
	if j.window == nil || j.windowPermitsFull(at) {
		return "", 0, nil
	}
	for _, s := range ordered(j.active) {
		if j.windowCoversPermit(s, at) {
			return s.ID, j.window.Sequence, nil
		}
	}
	return "", 0, nil
}

// ApprovePermitUnderWindow records the open approve-all window allowing one command permit, with no click
// (DEC-123). The permit must have been proposed after the window opened, and the window's permit limits
// must have room.
func (j *Journal) ApprovePermitUnderWindow(f Frozen, window int64, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.isStopping() {
		return ErrStopping
	}
	if err := j.sweepWindows(at); err != nil {
		return err
	}
	s := j.states[f.ID]
	if j.window == nil || j.window.Sequence != window || !j.windowCoversPermit(s, at) || f.Version != s.Version {
		return ErrTransition
	}
	if j.windowPermitsFull(at) {
		return Refusal{Code: WindowStartLimit}
	}
	bound, err := freezeApproval(s.Proposal, f.Binding, "", "")
	if err != nil || !reflect.DeepEqual(f, bound) {
		return ErrStale
	}
	return j.action(frame{ID: f.ID, Kind: "approved", Frozen: &bound, ClickWindow: window, WindowAuto: true}, at)
}
