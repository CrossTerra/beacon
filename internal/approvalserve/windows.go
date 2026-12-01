package approvalserve

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/CrossTerra/beacon/internal/approval"
)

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
