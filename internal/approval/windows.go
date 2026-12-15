package approval

import (
	"bytes"
	"crypto/sha256"
	"maps"
	"time"
)

const WindowLifetime = 3 * time.Hour
const WindowScope = "all"

// ApproveAllLimit leaves room for normal final provider reads without increasing their quota.
const ApproveAllLimit = 10

// Allow small clock corrections without giving substantial backwards steps more window time.
const windowClockTolerance = 30 * time.Second

// WindowGrant is the authority bound alongside the ordered frozen approvals.
type WindowGrant struct {
	Scope    string `json:"scope"`
	NotAfter string `json:"not_after"`
}

func NewWindowGrant(at time.Time) WindowGrant {
	return WindowGrant{WindowScope, timestamp(at.Add(WindowLifetime))}
}

func (g WindowGrant) Expiry() time.Time {
	t, _ := time.Parse("2006-01-02T15:04:05.000Z", g.NotAfter)
	return t
}

func (g WindowGrant) Statement() Object {
	return Object{"scope": g.Scope, "not_after": g.NotAfter}
}

func (g WindowGrant) valid(at time.Time) bool {
	exp := g.Expiry()
	return g.Scope == WindowScope && timestamp(exp) == g.NotAfter &&
		exp.After(at) && !exp.After(at.Add(WindowLifetime))
}

type WindowEnd string

const (
	WindowExpired         WindowEnd = "expired"
	WindowEndedByPerson   WindowEnd = "ended_by_person"
	WindowLocked          WindowEnd = "locked"
	WindowRestart         WindowEnd = "restart"
	WindowSettingsChanged WindowEnd = "settings_changed"
	WindowPasskeyReset    WindowEnd = "passkey_reset"
	WindowVaultChanged    WindowEnd = "vault_changed"
	WindowPairingChanged  WindowEnd = "pairing_changed"
	WindowReplaced        WindowEnd = "replaced"
)

func (r WindowEnd) valid() bool {
	switch r {
	case WindowExpired, WindowEndedByPerson, WindowLocked, WindowRestart, WindowSettingsChanged,
		WindowPasskeyReset, WindowVaultChanged, WindowPairingChanged, WindowReplaced, "tripwire":
		return true
	}
	return false
}

type OpenWindow struct {
	WindowGrant
	Sequence                  int64     `json:"sequence"`
	Uses                      int       `json:"uses"`
	OpenedAt                  time.Time `json:"-"` // browser retry authorization; not part of the grant or wire format
	HourlyStarts, HourlyLimit int       `json:"-"` // browser snapshot of the shared rolling budget
}

type approvalWindow struct {
	OpenWindow
	openedAt     time.Time
	bindings     map[Action]bool
	steadyOpened time.Time     // process-local monotonic reading; never serialized or reconstructed on replay
	wallOpened   time.Time     // paired sample; openedAt is the recorded assertion time instead
	wallLead     time.Duration // greatest wall time gained relative to steady time (for example during sleep)
	// Only live openings own custody. These functions are never serialized or reconstructed.
	destroy func()
	changed func() WindowEnd
}

// WindowGuard binds live custody to the enrollment and write/pairing files sampled before unsealing.
type WindowGuard struct {
	VaultHash [sha256.Size]byte
	Changed   func() WindowEnd
	Bindings  map[Action]bool
}

// ApproveWindow commits the window and all its individual approvals, then takes custody.
// Callbacks run under the journal lock and must not call back into the journal.
func (j *Journal) ApproveWindow(items []Frozen, credentialID, challenge []byte, at time.Time, grant WindowGrant, destroy func(), guard WindowGuard) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.isStopping() || !j.passkeys.active() || len(credentialID) == 0 || len(challenge) != sha256.Size || len(items) > ApproveAllLimit {
		return ErrTransition
	}
	if !j.healthy() {
		return ErrJournalIO
	}
	if !bytes.Equal(guard.VaultHash[:], j.passkeys.hash) || guard.Changed == nil || guard.Changed() != "" {
		return ErrStale
	}
	if !grant.valid(time.UnixMilli(at.UnixMilli())) {
		return ErrStale
	}
	parts, err := j.approvalFrames(items, credentialID, nil, at, true)
	if err != nil {
		return err
	}
	wall, steady, err := j.sweepWindowClock(at)
	if err != nil {
		return err
	}
	if !grant.valid(time.UnixMilli(wall.UnixMilli())) {
		return ErrStale
	}
	opening := windowOpening{WindowGrant: grant, Salt: nonce(), Approved: make([]windowApproval, 0, len(parts))}
	for _, f := range parts {
		opening.Approved = append(opening.Approved, windowApproval{f.ID, f.Frozen.Hash})
	}
	frames := make([]frame, 0, 2+len(parts))
	if j.window != nil {
		frames = append(frames, j.windowEnd(WindowReplaced))
	}
	frames = append(frames, frame{Kind: "window_opened", Window: &opening, CredentialID: bytes.Clone(credentialID), BatchChallenge: bytes.Clone(challenge)})
	frames = append(frames, parts...)
	if err := j.commitWindowBatch(frames, at); err != nil {
		return err
	}
	w := j.window
	w.openedAt, w.wallOpened, w.steadyOpened = at.Round(0), wall, steady
	w.bindings = maps.Clone(guard.Bindings)
	w.destroy, w.changed = destroy, guard.Changed
	return nil
}

func (j *Journal) clearWindows() {
	if j.window != nil {
		j.window.clear()
	}
}

func (w *approvalWindow) clear() {
	if w.destroy != nil {
		w.destroy()
		w.destroy = nil
	}
	w.changed = nil
}

func (j *Journal) Window(at time.Time) (*OpenWindow, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.sweepWindows(at); err != nil {
		return nil, err
	}
	if j.window == nil {
		return nil, nil
	}
	out := j.window.OpenWindow
	out.OpenedAt = j.window.openedAt
	out.HourlyLimit = j.windowLimits.perHour
	now := j.steadyNow() // the same clock used to charge starts, independent of window expiry
	for _, started := range j.windowLimits.starts {
		if now.Sub(started) < time.Hour {
			out.HourlyStarts++
		}
	}
	return &out, nil
}

// LockWindows can only remove authority. EndWindow additionally pins the exact opening so a stale
// browser form cannot end a newer grant.
func (j *Journal) LockWindows(at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.sweepWindows(at); err != nil {
		return err
	}
	return j.endWindows(WindowLocked, at)
}

func (j *Journal) EndWindow(sequence int64, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.sweepWindows(at); err != nil {
		return err
	}
	if j.window != nil && j.window.Sequence == sequence {
		return j.endWindows(WindowEndedByPerson, at)
	}
	return nil
}

func (j *Journal) endWindows(reason WindowEnd, at time.Time) error {
	if j.window == nil {
		return nil
	}
	j.clearWindows() // even if the end append fails
	return j.action(j.windowEnd(reason), at)
}

func (j *Journal) windowEnd(reason WindowEnd) frame {
	return frame{Kind: "window_ended", WindowSeq: j.window.Sequence, Reason: string(reason)}
}

// SetWindowClock installs the service clock before it starts serving. time.Now
// gives both clocks in one sample. Journal fixtures may instead supply an
// explicit logical time at each call, with no independent steady clock.
func (j *Journal) SetWindowClock(now func() time.Time) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.window == nil {
		j.windowNow = now
	}
}

func (j *Journal) sampleWindowClock(at time.Time) (wall, steady time.Time) {
	if j.windowClockSample != nil {
		return j.windowClockSample()
	}
	if j.windowNow != nil {
		at = j.windowNow()
	}
	return at.Round(0), at
}

func (j *Journal) sweepWindows(at time.Time) error {
	_, _, err := j.sweepWindowClock(at)
	return err
}

func (w *approvalWindow) expired(wall, steady time.Time) bool {
	steadyElapsed := steady.Sub(w.steadyOpened)
	lead := wall.Sub(w.wallOpened.Add(steadyElapsed))
	// Count observed sleep toward the grant even if the wall clock later steps back.
	// A small correction cannot extend the deadline; a large one revokes outright.
	w.wallLead = max(w.wallLead, lead)
	return !wall.Before(w.Expiry()) || steadyElapsed >= w.Expiry().Sub(w.wallOpened)-w.wallLead || lead < w.wallLead-windowClockTolerance
}

func (j *Journal) sweepWindowClock(at time.Time) (wall, steady time.Time, err error) {
	if !j.healthy() {
		return time.Time{}, time.Time{}, ErrJournalIO
	}
	var reason WindowEnd
	if j.window != nil && j.window.changed != nil {
		reason = j.window.changed()
	}
	wall, steady = j.sampleWindowClock(at) // sample after any file checks
	if w := j.window; w != nil {
		if w.expired(wall, steady) {
			reason = WindowExpired
		}
		if reason != "" {
			err = j.endWindows(reason, wall)
		}
	}
	return wall, steady, err
}
