package vault

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"

	"github.com/tobischo/gokeepasslib/v3"

	"github.com/CrossTerra/beacon/internal/statefile"
)

const GoogleOAuthOrigin = "https://oauth2.googleapis.com"

var ErrGoogleActionAccount = errors.New("action read slot belongs to a different account")

func GoogleActionReadBinding(account string) Binding {
	return Binding{Service: "google-actions", Origin: GoogleOAuthOrigin, Account: account, Use: "read"}
}

func GoogleCollectorClientBinding(account string) Binding {
	return Binding{Service: "google", Origin: GoogleOAuthOrigin, Account: "google:" + account + ":client", Use: "read"}
}

func GoogleCollectorRefreshBinding(account string) Binding {
	b := GoogleCollectorClientBinding(account)
	b.Account = "google:" + account + ":refresh"
	return b
}

// GoogleActionRead checks the service-wide singleton before returning a value. An
// account edit must not orphan a grant or let Disconnect remove a different account's ciphertext.
func GoogleActionRead(dir, account string) (string, error) {
	key, err := readKeyFile(dir)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			// A missing Secret Service item can also report not-exist with a database present.
			if _, statErr := os.Lstat(filepath.Join(dir, dbName)); errors.Is(statErr, os.ErrNotExist) {
				return "", os.ErrNotExist
			}
			return "", ErrKeyMissing
		case errors.Is(err, ErrKeyMissing), errors.Is(err, ErrLocked):
			return "", err
		default:
			return "", ErrUnreadable
		}
	}
	defer clear(key)
	body, _, err := readDB(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrPartial // key exists but the database does not
	}
	if err != nil {
		return "", ErrUnreadable
	}
	db, err := decode(body, key)
	if err != nil || db.UnlockProtectedEntries() != nil {
		return "", ErrUnreadable
	}
	e, err := googleActionEntry(beaconGroup(db), GoogleActionReadBinding(account))
	if err != nil {
		return "", err
	}
	return e.GetPassword(), nil
}

func googleActionEntry(g *gokeepasslib.Group, b Binding) (*gokeepasslib.Entry, error) {
	var entry *gokeepasslib.Entry
	for i := range g.Entries {
		e := &g.Entries[i]
		if e.GetContent("beacon.service") != b.Service {
			continue
		}
		if entry != nil || duplicateEntryFields(e) || e.Get(pairCommit) != nil {
			return nil, ErrAmbiguous
		}
		entry = e
	}
	if entry == nil {
		return nil, os.ErrNotExist
	}
	if !matchesBinding(entry, b) {
		return nil, ErrGoogleActionAccount
	}
	return entry, nil
}

// GoogleCollectorClient requires both collector slots in one vault generation. It never
// releases the collector refresh grant. When revoking, refuse an aliased collector token.
func GoogleCollectorClient(dir, account string, revoking []byte) (string, error) {
	key, err := readKeyFile(dir)
	if err != nil {
		return "", err
	}
	defer clear(key)
	body, _, err := readDB(dir)
	if err != nil {
		return "", err
	}
	db, err := decode(body, key)
	if err != nil || db.UnlockProtectedEntries() != nil {
		return "", ErrUnreadable
	}
	g := beaconGroup(db)
	client := find(g, GoogleCollectorClientBinding(account))
	refresh := find(g, GoogleCollectorRefreshBinding(account))
	if len(client) == 0 || len(refresh) == 0 {
		return "", os.ErrNotExist
	}
	for _, slot := range [][]*gokeepasslib.Entry{client, refresh} {
		if len(slot) != 1 || duplicateEntryFields(slot[0]) || slot[0].Get(pairCommit) != nil || slot[0].GetPassword() == "" {
			return "", ErrAmbiguous
		}
	}
	if bytes.Equal(revoking, []byte(refresh[0].GetPassword())) {
		return "", ErrConflict
	}
	return client[0].GetPassword(), nil
}

// DeleteGoogleActionRead removes only the action read slot and only the value the caller opened.
// No other slot, including the collector's client and refresh entries, is changed.
func DeleteGoogleActionRead(dir, account, expected string) error {
	if !statefile.HoldsInstance(dir) || expected == "" {
		return ErrConflict
	}
	key, err := readKeyFile(dir)
	if err != nil {
		return err
	}
	defer clear(key)
	body, info, err := readDB(dir)
	if err != nil {
		return err
	}
	db, err := decode(body, key)
	if err != nil || db.UnlockProtectedEntries() != nil {
		return ErrUnreadable
	}
	b := GoogleActionReadBinding(account)
	g := beaconGroup(db)
	e, err := googleActionEntry(g, b)
	if err != nil {
		return err
	}
	if e.GetPassword() != expected {
		return ErrConflict
	}
	for i := range g.Entries {
		if &g.Entries[i] == e {
			copy(g.Entries[i:], g.Entries[i+1:])
			g.Entries[len(g.Entries)-1] = gokeepasslib.Entry{}
			g.Entries = g.Entries[:len(g.Entries)-1]
			break
		}
	}
	if err := db.LockProtectedEntries(); err != nil {
		return ErrUnreadable
	}
	return save(dir, db, sha256.Sum256(body), info)
}
