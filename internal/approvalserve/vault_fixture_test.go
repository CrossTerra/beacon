package approvalserve

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/tobischo/gokeepasslib/v3"
)

// seedFastVault creates an empty, private, real KDBX fixture before the service starts.
// Only the KDF cost is reduced; saves, reads and credential binding still use Beacon's
// normal paths. TestServeOnlyMergesAfterAssertionAndUnsealing exercises production creation.
func seedFastVault(t *testing.T, dir string) {
	t.Helper()
	var raw [32]byte
	_, err := rand.Read(raw[:])
	must(t, err)
	sum := sha256.Sum256(raw[:])
	key := fmt.Appendf(nil, `<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash="%X">%X</Data></Key></KeyFile>`, sum[:4], raw)
	db := gokeepasslib.NewDatabase(gokeepasslib.WithDatabaseKDBXVersion4())
	db.Credentials, err = gokeepasslib.NewKeyDataCredentials(key)
	must(t, err)
	h := db.Header.FileHeaders
	h.CipherID = gokeepasslib.CipherChaCha20
	h.KdfParameters.UUID = gokeepasslib.KdfArgon2id
	h.KdfParameters.Memory = 64 << 10 // 64 KiB instead of 64 MiB; only in this file
	h.KdfParameters.Iterations = 2
	h.KdfParameters.Parallelism = 2
	h.KdfParameters.Version = 0x13
	var buf bytes.Buffer
	must(t, gokeepasslib.NewEncoder(&buf).Encode(db))
	must(t, os.WriteFile(filepath.Join(dir, "unattended.keyx"), key, 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "unattended.kdbx"), buf.Bytes(), 0o600))
}
