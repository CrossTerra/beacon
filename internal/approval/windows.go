package approval

import (
	"bytes"
	"crypto/sha256"
	"time"
)

const WindowLifetime = 3 * time.Hour
const WindowScope = "type"

// Allow small clock corrections without giving substantial backwards steps more window time.
const windowClockTolerance = time.Second

func (a Action) SupportsWindow() bool { return a == Merge || a == Run }

// WindowGrant is the separate authority bound alongside one frozen approval.
type WindowGrant struct {
	Action   Action `json:"action"`
	Scope    string `json:"scope"`
	NotAfter string `json:"not_after"`
}

func NewWindowGrant(a Action, at time.Time) WindowGrant {
	return WindowGrant{a, WindowScope, timestamp(at.Add(WindowLifetime))}
}

func (g WindowGrant) Expiry() time.Time {
	t, _ := time.Parse("2006-01-02T15:04:05.000Z", g.NotAfter)
	return t
}

func (g WindowGrant) Statement() Object {
	return Object{"action": string(g.Action), "scope": g.Scope, "not_after": g.NotAfter}
}

func (g WindowGrant) statement(proposal, salt string) Object {
	o := g.Statement()
	o["v"], o["proposal"], o["salt"] = int64(1), proposal, salt
	return o
}

func (g WindowGrant) valid(a Action, at time.Time) bool {
	exp := g.Expiry()
	return a.SupportsWindow() && g.Action == a && g.Scope == WindowScope && timestamp(exp) == g.NotAfter &&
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
	Proposal string `json:"proposal"`
}

type approvalWindow struct {
	OpenWindow
	openedAt     time.Time
	steadyOpened time.Time // process-local monotonic reading; never serialized or reconstructed on replay
	// Only live openings own custody. These functions are never serialized or reconstructed.
	destroy func()
	changed func() WindowEnd
}

// WindowGuard binds live custody to the enrollment and write/pairing files sampled before unsealing.
type WindowGuard struct {
	VaultHash [sha256.Size]byte
	Changed   func() WindowEnd
}

// ApproveWindow commits an individual approval and transfers custody only after the frame is durable.
// Callbacks run under the journal lock and must not call back into the journal.
func (j *Journal) ApproveWindow(f Frozen, credentialID []byte, at time.Time, grant WindowGrant, destroy func(), guard WindowGuard) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.stopping || !j.passkeys.active() || len(credentialID) == 0 || (grant.Action == Merge) != (destroy != nil) {
		return ErrTransition
	}
	steadyOpened := j.steadyNow() // keep the monotonic reading from time.Now
	if err := j.sweepWindows(at); err != nil {
		return err
	}
	if !bytes.Equal(guard.VaultHash[:], j.passkeys.hash) || guard.Changed == nil || guard.Changed() != "" {
		return ErrStale
	}
	if err := j.approve([]Frozen{f}, credentialID, nil, at, &grant); err != nil {
		return err
	}
	w := j.windows[grant.Action]
	w.openedAt, w.steadyOpened = at.Round(0), steadyOpened
	w.destroy, w.changed = destroy, guard.Changed
	return nil
}

func (j *Journal) clearWindows() {
	for _, w := range j.windows {
		w.clear()
	}
}

func (w *approvalWindow) clear() {
	if w.destroy != nil {
		w.destroy()
		w.destroy = nil
	}
	w.changed = nil
}

func (j *Journal) Windows(at time.Time) ([]OpenWindow, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.sweepWindows(at); err != nil {
		return nil, err
	}
	out := make([]OpenWindow, 0, len(j.windows))
	for _, a := range [...]Action{Merge, Run} {
		if w := j.windows[a]; w != nil {
			out = append(out, w.OpenWindow)
		}
	}
	return out, nil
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

func (j *Journal) EndWindow(id string, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.sweepWindows(at); err != nil {
		return err
	}
	for _, w := range j.windows {
		if w.Proposal == id {
			return j.endWindow(w, WindowEndedByPerson, at)
		}
	}
	return nil
}

func (j *Journal) endWindows(reason WindowEnd, at time.Time) error {
	// Destroy every secret first, even if the first journal append fails.
	j.clearWindows()
	for _, a := range [...]Action{Merge, Run} {
		if w := j.windows[a]; w != nil {
			if err := j.endWindow(w, reason, at); err != nil {
				return err
			}
		}
	}
	return nil
}

func (j *Journal) endWindow(w *approvalWindow, reason WindowEnd, at time.Time) error {
	w.clear()
	return j.transition(w.Proposal, "window_ended", string(reason), at)
}

func (j *Journal) sweepWindows(at time.Time) error {
	if !j.healthy() {
		return ErrJournalIO
	}
	wall := at.Round(0) // the monotonic clock can pause during sleep
	steady := j.steadyNow()
	for _, a := range [...]Action{Merge, Run} {
		w := j.windows[a]
		if w == nil {
			continue
		}
		var reason WindowEnd
		wallElapsed, steadyElapsed := wall.Sub(w.openedAt), steady.Sub(w.steadyOpened)
		// The process's steady clock cannot be set by the user. At each check, no wall-clock
		// changes can keep a window open beyond three hours of running time plus the tolerance.
		// Time asleep still counts toward the signed wall-clock deadline.
		if !wall.Before(w.Expiry()) || steadyElapsed > wallElapsed+windowClockTolerance {
			reason = WindowExpired
		} else if w.changed != nil {
			reason = w.changed()
		}
		if reason != "" {
			if err := j.endWindow(w, reason, at); err != nil {
				return err
			}
		}
	}
	return nil
}
