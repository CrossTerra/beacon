package approval

import (
	"bytes"
	"reflect"
	"time"
)

// ApprovePermitByClick records the person's click on Allow for one command permit while an approve-all
// window is open (DEC-111). The review checked that the click came from a passkey session whose latest
// assertion was made in this window, at or after it opened; the frame records that session's credential
// and the window. It never covers anything but a pending permit, and the window must still be open.
func (j *Journal) ApprovePermitByClick(f Frozen, credentialID []byte, window int64, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.isStopping() {
		return ErrStopping
	}
	if len(credentialID) == 0 || window <= 0 {
		return ErrTransition
	}
	if err := j.sweepWindows(at); err != nil {
		return err
	}
	if !j.clickWindowOpen(window, at) {
		return ErrTransition
	}
	s := j.states[f.ID]
	if s == nil || s.Type != CommandPermit || s.Status != "pending" || f.Version != s.Version ||
		!at.Before(s.ExpiresAt) || at.Before(s.ProposedAt) {
		return ErrTransition
	}
	bound, err := freezeApproval(s.Proposal, f.Binding, "", "")
	if err != nil || !reflect.DeepEqual(f, bound) {
		return ErrStale
	}
	return j.action(frame{ID: f.ID, Kind: "approved", Frozen: &bound, CredentialID: bytes.Clone(credentialID), ClickWindow: window}, at)
}

// clickWindowOpen reports whether the given window is the open one at this time, live or on replay.
func (j *Journal) clickWindowOpen(window int64, at time.Time) bool {
	w := j.window
	return w != nil && w.Sequence == window && !at.Before(w.openedAt) && at.Before(w.Expiry())
}
