package keychain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/vault"
)

// ActionSlot names one credential, not a provider-wide token pair. Reserved legacy
// names map to the original storage and authenticated data, without migration.
type ActionSlot struct {
	Name, Kind string
	Binding    vault.Binding
}

func (s ActionSlot) location(write bool) (b vault.Binding, file string, ok bool) {
	b = s.Binding
	if !vault.ValidSlotName(s.Name) || !strings.HasPrefix(s.Kind, b.Service+".") || b.Use != "" {
		return b, "", false
	}
	switch s.Kind {
	case "github.read", "jira.read":
		if write || s.Name == "github-write" {
			return b, "", false
		}
		b.Use = "read:" + s.Name
		if s.Name == "github-read" {
			if s.Kind != "github.read" {
				return b, "", false
			}
			b.Use = "read"
		}
		return b, "", true
	case "github.write", "github.actions", "jira.write", "jira.delete":
		if !write || s.Name == "github-read" {
			return b, "", false
		}
		if s.Name == "github-write" {
			return b, "github", s.Kind == "github.write"
		}
		b.Use = "write:" + s.Kind + ":" + s.Name
		return b, "slot:" + s.Name, true
	}
	return b, "", false
}

func ActionSlotToken(form url.Values) (Secret, error) {
	values := form["slot_token"]
	delete(form, "slot_token")
	if len(values) != 1 {
		return Secret{}, errActionCredential
	}
	s := Secret{value: []byte(values[0])}
	if !ActionToken(s) {
		s.Clear()
		return Secret{}, errActionCredential
	}
	return s, nil
}

func (s ActionSlot) Read(dir string) (Secret, error) {
	b, _, ok := s.location(false)
	if !ok {
		return Secret{}, errActionCredential
	}
	return readBound(dir, b)
}

func (s ActionSlot) StoreRead(dir string, token Secret) error {
	b, _, ok := s.location(false)
	if !ok || !ActionToken(token) || !approval.HoldsInstance(dir) {
		return errActionCredential
	}
	if err := vault.Create(dir); err != nil && !errors.Is(err, vault.ErrExists) {
		return errActionCredential
	}
	if err := vault.PutDistinct(dir, b, string(token.value)); err != nil {
		return err
	}
	s.noteSaved(dir)
	return nil
}

func (s ActionSlot) Seal(dir string, token Secret, key []byte) error {
	b, file, ok := s.location(true)
	aead, err := actionCipher(key)
	if !ok || err != nil || !ActionToken(token) {
		return errActionCredential
	}
	if used, err := InUnattended(dir, token); err != nil {
		return errActionCredential
	} else if used {
		return vault.ErrCredentialReused
	}
	if err := vault.StoreSealed(dir, file, aead.Seal(nil, nil, token.value, slotAAD(b))); err != nil {
		return err
	}
	s.noteSaved(dir)
	return nil
}

func (s ActionSlot) Unseal(dir string, key []byte) (Secret, error) {
	b, file, ok := s.location(true)
	aead, err := actionCipher(key)
	if !ok || err != nil {
		return Secret{}, errActionCredential
	}
	sealed, err := vault.LoadSealed(dir, file)
	if err != nil {
		return Secret{}, errActionCredential
	}
	value, err := aead.Open(nil, nil, sealed, slotAAD(b))
	secret := Secret{value: value}
	if err != nil || !ActionToken(secret) {
		secret.Clear()
		return Secret{}, errActionCredential
	}
	return secret, nil
}

func slotAAD(b vault.Binding) []byte {
	aad := writeBinding(b)
	if b.Use != "" {
		aad = append(aad, '\x00')
		aad = append(aad, b.Use...)
	}
	return aad
}

// SaveStatus reports an advisory receipt without opening a vault. For read
// slots it confirms the last save for this binding, not current vault contents.
func (s ActionSlot) SaveStatus(dir string) string {
	path, stamp, legacy := s.saveStamp(dir)
	if stamp == "" {
		return "not_saved"
	}
	f, err := approval.OpenPrivate(path, os.O_RDONLY)
	if err == nil {
		defer f.Close()
		var body [65]byte
		n, _ := f.Read(body[:])
		if receipt := string(body[:n]); receipt == stamp || (legacy != "" && receipt == legacy) {
			return "saved"
		}
	}
	return "unknown"
}

func (s ActionSlot) noteSaved(dir string) {
	if path, stamp, _ := s.saveStamp(dir); stamp != "" {
		_ = approval.WritePrivate(path, []byte(stamp))
	}
}

func (s ActionSlot) saveStamp(dir string) (path, stamp, legacy string) {
	if !vault.ValidSlotName(s.Name) {
		return "", "", ""
	}
	path = filepath.Join(dir, "provider-slot-"+s.Name+".receipt")
	name := "unattended.kdbx"
	_, file, write := s.location(true)
	if write {
		name = "write-" + strings.TrimPrefix(file, "slot:") + ".sealed"
	} else if _, _, ok := s.location(false); !ok {
		return "", "", ""
	}
	info, err := approval.CheckPrivate(filepath.Join(dir, name), 0o600)
	if err != nil {
		return path, "", ""
	}
	b := s.Binding
	binding := name + "\x00" + s.Name + "\x00" + s.Kind + "\x00" + b.Origin + "\x00" + b.Account + "\x00" + b.Workspace
	old := sha256.Sum256([]byte(binding + "\x00" + info.ModTime().UTC().String()))
	if write {
		return path, hex.EncodeToString(old[:]), ""
	}
	// The shared database is replaced for unrelated slots and collectors. Its
	// timestamp is not a per-slot revision and does not belong in this receipt.
	sum := sha256.Sum256([]byte("provider-read-slot/v2\x00" + binding))
	return path, hex.EncodeToString(sum[:]), hex.EncodeToString(old[:])
}
