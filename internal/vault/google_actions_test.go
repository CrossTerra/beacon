package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tobischo/gokeepasslib/v3"
)

func TestGoogleActionReadDistinguishesAmbiguousAndIncompleteVault(t *testing.T) {
	dir := t.TempDir()
	require := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	require(os.Chmod(dir, 0o700))
	const account = "example@example.test"
	assertReadError := func(want error) {
		t.Helper()
		if value, err := GoogleActionRead(dir, account); value != "" || !errors.Is(err, want) {
			t.Fatalf("read error = %v, want %v with no value", err, want)
		}
	}
	assertReadError(os.ErrNotExist)
	key, err := keyFile(make([]byte, 32))
	require(err)
	defer clear(key)
	require(os.WriteFile(filepath.Join(dir, keyName), key, 0o600))
	assertReadError(ErrPartial)
	db, err := newDB(key)
	require(err)
	g := beaconGroup(db)
	b := GoogleActionReadBinding(account)
	g.Entries = append(g.Entries, newBoundEntry(b, "synthetic-first-slot"), newBoundEntry(b, "synthetic-second-slot"))
	require(db.LockProtectedEntries())
	var buf bytes.Buffer
	require(gokeepasslib.NewEncoder(&buf).Encode(db))
	require(writePrivate(dir, dbName, buf.Bytes()))
	assertReadError(ErrAmbiguous)
	require(os.Remove(filepath.Join(dir, keyName)))
	assertReadError(ErrKeyMissing)
}
