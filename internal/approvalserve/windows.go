package approvalserve

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/review"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

type windowToken struct {
	copy  func() keychain.Secret
	clear func()
}

// Both GitHub actions use the same sealed slot and the same locked page.
func windowTokenAction(a approval.Action) approval.Action {
	if a == approval.PRCreate {
		return approval.Merge
	}
	return a
}

func lockWindowToken(token keychain.Secret) (windowToken, error) {
	locked, err := token.LockedCopy()
	if err != nil {
		return windowToken{}, err
	}
	return windowToken{locked.DispatchCopy, locked.Clear}, nil
}

func (d *dispatcher) submitWindow(turn review.DispatchTurn, unseal func([]byte) (map[approval.Action]keychain.Secret, error), items []approval.Frozen,
	credentialID, challenge, key []byte, pins []io.Closer, grant approval.WindowGrant) error {
	defer clear(key)
	if d.ctx.Err() != nil || len(key) != 32 || len(items) > approval.ApproveAllLimit || len(pins) != len(items) || d.windowState == nil {
		return approval.ErrTransition
	}
	releaseSlot, ok := d.take(turn)
	if !ok {
		return approval.ErrTransition
	}
	var reservations []func()
	var tokens map[approval.Action]keychain.Secret
	var deferred []*deferredMerge
	release := func() {
		for _, done := range reservations {
			done()
		}
		for _, token := range tokens {
			token.Clear()
		}
		releaseSlot()
	}
	locked := make(map[approval.Action]windowToken)
	destroy := func() {
		for _, token := range locked {
			token.clear()
		}
		clear(locked)
	}
	committed := false
	defer func() {
		if !committed {
			for _, job := range deferred {
				job.close()
			}
			destroy()
			release()
		}
	}()
	guard, err := d.windowState()
	if err != nil {
		return err
	}
	types := make([]approval.Action, len(items))
	work := make([]readyAction, 0, len(items))
	for i, f := range items {
		v, _, err := d.j.Get(f.ID, d.now())
		if err != nil {
			return err
		}
		h := d.handlers[v.Type]
		if v.Status != "pending" || v.Version != f.Version || h == nil || !v.WindowEligible() {
			return approval.ErrStale
		}
		if v.Type == approval.Run {
			local, ok := h.(interface {
				Reserve(*approval.Frozen, *supervisor.Directory) (func(), error)
			})
			directory, _ := pins[i].(*supervisor.Directory)
			if !ok {
				return approval.ErrTransition
			}
			if _, err := h.Unlock(&f, key); err != nil {
				return err
			}
			done, err := local.Reserve(&f, directory)
			if err != nil {
				return err
			}
			reservations = append(reservations, done)
		} else if bound, ok := h.(interface{ MatchesWindowBinding(*approval.Frozen) bool }); !ok || !bound.MatchesWindowBinding(&f) {
			return approval.ErrStale
		}
		types[i] = v.Type
		work = append(work, readyAction{id: f.ID, h: h})
	}
	tokens, err = unseal(key)
	clear(key)
	if err != nil {
		return err
	}
	guard.Bindings = make(map[approval.Action]bool)
	for action, token := range tokens {
		lockedToken, err := d.lockToken(token)
		if err != nil {
			return approval.Refusal{Code: "credential_unavailable"}
		}
		locked[action] = lockedToken
		guard.Bindings[action] = true
	}
	if guard.Bindings[approval.Merge] && d.handlers[approval.PRCreate] != nil {
		guard.Bindings[approval.PRCreate] = true
	}
	used := make(map[approval.Action]bool)
	for i, a := range types {
		a = windowTokenAction(a)
		work[i].token = tokens[a]
		if a != approval.Run && work[i].token.Empty() {
			return approval.Refusal{Code: "credential_unavailable"}
		}
		if types[i] == approval.Merge && items[i].Params["when_ready"] == true {
			job, err := d.prepareDeferredMerge(items[i], work[i].h, work[i].token)
			if err != nil {
				return err
			}
			deferred = append(deferred, job)
			work[i].h = nil // launched separately, not as a normal asserted start
			continue
		}
		used[a] = true
	}
	for a, token := range tokens {
		if !used[a] {
			token.Clear() // only the locked copy is needed if there is no initial action for this binding
			delete(tokens, a)
		}
	}
	if err := d.j.ApproveWindow(items, credentialID, challenge, d.now(), grant, destroy, guard); err != nil {
		return err
	}
	committed = true
	d.custody = locked
	for _, job := range deferred {
		d.launchDeferredMerge(job)
	}
	work = slices.DeleteFunc(work, func(a readyAction) bool { return a.h == nil })
	d.startWork(work, release)
	return nil
}

type windowFile struct {
	name   string
	reason approval.WindowEnd
	stat   bool // only observe metadata for the unattended database, never open or decrypt it here
}

var windowFiles = [...]windowFile{
	{"passkey-reset.json", approval.WindowPasskeyReset, false},
	{"write-vault.json", approval.WindowVaultChanged, false},
	{"write-github.sealed", approval.WindowVaultChanged, false},
	{"write-slack.sealed", approval.WindowVaultChanged, false},
	{"settings.json", approval.WindowPairingChanged, false},
	{"action-providers.json", approval.WindowPairingChanged, false},
	{"signal-onboarding/connection.json", approval.WindowPairingChanged, false},
	{"unattended.kdbx", approval.WindowPairingChanged, true},
}

type fileStamp struct {
	info os.FileInfo
	hash [sha256.Size]byte
}

func stamp(dir string, f windowFile) (fileStamp, error) {
	path := filepath.Join(dir, f.name)
	i, err := approval.CheckPrivate(path, 0o600)
	if errors.Is(err, os.ErrNotExist) {
		return fileStamp{}, nil
	}
	if err != nil {
		return fileStamp{}, approval.ErrStale
	}
	if f.stat {
		return fileStamp{info: i}, nil
	}
	r, err := approval.OpenPrivate(path, os.O_RDONLY)
	if err != nil {
		return fileStamp{}, err
	}
	defer r.Close()
	opened, err := r.Stat()
	if err != nil || !os.SameFile(i, opened) {
		return fileStamp{}, approval.ErrStale
	}
	const limit = 64 << 10
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(b) > limit {
		return fileStamp{}, approval.ErrStale
	}
	return fileStamp{info: i, hash: sha256.Sum256(b)}, nil
}

func (a fileStamp) same(b fileStamp) bool {
	if a.info == nil || b.info == nil {
		return a.info == nil && b.info == nil
	}
	return a.hash == b.hash && os.SameFile(a.info, b.info) && a.info.Size() == b.info.Size() && a.info.ModTime().Equal(b.info.ModTime())
}

// Compare only small sealed/configuration files and the identity of the encrypted database.
// A missing optional file becoming present, an unreadable file or an external replacement all revoke.
func (d *dispatcher) watchWindowFiles(dir string) (approval.WindowGuard, error) {
	var before [len(windowFiles)]fileStamp
	var guard approval.WindowGuard
	for i, f := range windowFiles {
		s, err := stamp(dir, f)
		if err != nil {
			return approval.WindowGuard{}, err
		}
		before[i] = s
		if f.name == "write-vault.json" {
			guard.VaultHash = s.hash
		}
	}
	guard.Changed = func() approval.WindowEnd {
		// The settings path journals settings_changed itself after a successful save.
		if d.savingTokens.Load() {
			return ""
		}
		for i, f := range windowFiles {
			after, err := stamp(dir, f)
			if err != nil || !before[i].same(after) {
				return f.reason
			}
		}
		return ""
	}
	return guard, nil
}
