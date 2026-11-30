package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/tobischo/gokeepasslib/v3"
)

// A public, synthetic KeePassXC v2 key file; never used outside CLI tests.
var cliFixtureKey = func() string {
	key := sha256.Sum256([]byte("Beacon CLI test fixture"))
	hash := sha256.Sum256(key[:])
	return fmt.Sprintf(`<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="%X">%X</Data></Key></KeyFile>`, hash[:4], key[:])
}()

// Keep the KDBX format and Argon2id so real opens, writes and subprocesses
// still exercise the vault. Only this synthetic input has a lower memory cost:
// copying a full-cost fixture would still pay for derivation on every open and save.
var cliFixtureDB = sync.OnceValues(func() ([]byte, error) {
	db := gokeepasslib.NewDatabase(gokeepasslib.WithDatabaseKDBXVersion4())
	cred, err := gokeepasslib.NewKeyDataCredentials([]byte(cliFixtureKey))
	if err != nil {
		return nil, err
	}
	db.Credentials = cred
	kdf := db.Header.FileHeaders.KdfParameters
	kdf.UUID = gokeepasslib.KdfArgon2id
	kdf.Memory = 1 << 20 // 1 MiB, only for the fixture
	var buf bytes.Buffer
	err = gokeepasslib.NewEncoder(&buf).Encode(db)
	return buf.Bytes(), err
})

// Only call this on fresh private test state. Each test gets separate files,
// not links to the template or another test's mutable vault.
func seedCLIFixtureVault(t *testing.T, dir string) {
	t.Helper()
	db, err := cliFixtureDB()
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, "unattended.keyx"), []byte(cliFixtureKey), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "unattended.kdbx"), db, 0o600))
}
