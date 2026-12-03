package passkey

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/webauthn"
)

func TestCheckSetupState(t *testing.T) {
	for _, tc := range []struct{ rp, otherRP, url, otherURL, login string }{
		{"localhost", "box.tail.ts.net", approval.LocalOrigin, "https://box.tail.ts.net", ""},
		{"box.tail.ts.net", "localhost", "https://box.tail.ts.net", approval.LocalOrigin, "fixture@example.test"},
	} {
		t.Run(tc.rp, func(t *testing.T) {
			o, err := approval.ParseOrigin(tc.url, tc.login)
			if err != nil {
				t.Fatal(err)
			}
			empty := t.TempDir()
			if err := os.Chmod(empty, 0o700); err != nil {
				t.Fatal(err)
			}
			if got, err := CheckSetupState(empty, o, nil); got != [32]byte{} || err != nil {
				t.Fatalf("empty enrollment: %x, %v", got, err)
			}
			dir, _, prf, _ := registerRP(t, webauthn.RelyingParty{ID: tc.rp, Origin: tc.url})
			defer clear(prf)
			path := filepath.Join(dir, "passkeys.json")
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			vault, err := readVault(dir)
			if err != nil {
				t.Fatal(err)
			}
			hash := sha256.Sum256(vault)
			if got, err := CheckSetupState(dir, o, hash[:]); got != sha256.Sum256(original) || err != nil {
				t.Fatalf("intact enrollment: %x, %v", got, err)
			}
			requireRefusal := func(hash [32]byte) {
				t.Helper()
				if digest, err := CheckSetupState(dir, o, hash[:]); digest != [32]byte{} || !errors.Is(err, errSetupState) {
					t.Fatalf("accepted mismatched setup state: %x, %v", digest, err)
				}
			}
			requireRefusal([32]byte{})
			for _, edit := range []func(*storeFile){func(s *storeFile) { s.RPID = tc.otherRP }, func(s *storeFile) { s.Origin = tc.otherURL }} {
				var stored storeFile
				if err := json.Unmarshal(original, &stored); err != nil {
					t.Fatal(err)
				}
				edit(&stored)
				body, err := json.Marshal(stored)
				if err != nil {
					t.Fatal(err)
				}
				if err := approval.WritePrivate(path, body); err != nil {
					t.Fatal(err)
				}
				requireRefusal(hash)
			}
			if err := approval.WritePrivate(path, original); err != nil {
				t.Fatal(err)
			}
			var sealed vaultFile
			if err := json.Unmarshal(vault, &sealed); err != nil {
				t.Fatal(err)
			}
			sealed.Origin = tc.otherURL
			body, err := json.Marshal(sealed)
			if err != nil {
				t.Fatal(err)
			}
			if err := approval.WritePrivate(filepath.Join(dir, writeVaultName), body); err != nil {
				t.Fatal(err)
			}
			requireRefusal(sha256.Sum256(body)) // Even with a matching journal hash, the vault origin must match.
		})
	}
}
