package keychain

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/CrossTerra/beacon/internal/statefile"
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
	if s.Name == "hubspot-read" && s.Kind != "hubspot.read" || s.Name == "hubspot-write" && s.Kind != "hubspot.write" ||
		s.Kind == "hubspot.read" && s.Name != "hubspot-read" || s.Kind == "hubspot.write" && s.Name != "hubspot-write" {
		return b, "", false
	}
	switch s.Kind {
	case "github.read", "jira.read", "hubspot.read":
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
	case "github.write", "github.actions", "jira.write", "jira.delete", "hubspot.write":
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
	_, err := s.StoreReadWithStatus(dir, token)
	return err
}

func (s ActionSlot) StoreReadWithStatus(dir string, token Secret) (string, error) {
	b, _, ok := s.location(false)
	if !ok || !ActionToken(token) || !statefile.HoldsInstance(dir) {
		return "", errActionCredential
	}
	if err := vault.Create(dir); err != nil && !errors.Is(err, vault.ErrExists) {
		return "", errActionCredential
	}
	if err := vault.PutDistinct(dir, b, string(token.value)); err != nil {
		return "", err
	}
	stamp, _ := vault.ActionReadReceipt(dir, b, string(token.value))
	return s.noteReceipt(dir, stamp), nil
}

func (s ActionSlot) Seal(dir string, token Secret, key []byte) error {
	_, err := s.SealWithStatus(dir, token, key)
	return err
}

func (s ActionSlot) SealWithStatus(dir string, token Secret, key []byte) (string, error) {
	b, file, ok := s.location(true)
	aead, err := actionCipher(key)
	if !ok || err != nil || !ActionToken(token) {
		return "", errActionCredential
	}
	if used, err := InUnattended(dir, token); err != nil {
		return "", errActionCredential
	} else if used {
		return "", vault.ErrCredentialReused
	}
	sealed := aead.Seal(nil, nil, token.value, slotAAD(b))
	if s.Kind == "hubspot.write" {
		// Authenticate a keyed reuse check and the ciphertext together. Saving the read
		// slot can then rule out moving this key without opening the write ciphertext.
		mark := hubSpotSlotMAC(key, "candidate", token.value)
		marked := append(mark, sealed...)
		sealed = append(hubSpotSlotMAC(key, "sealed", marked), marked...)
	}
	if err := vault.StoreSealed(dir, file, sealed); err != nil {
		return "", err
	}
	return s.noteReceipt(dir, s.writeStamp(dir, file)), nil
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
	if s.Kind == "hubspot.write" {
		if !validHubSpotSeal(key, sealed) {
			return Secret{}, errActionCredential
		}
		sealed = sealed[2*sha256.Size:]
	}
	value, err := aead.Open(nil, nil, sealed, slotAAD(b))
	secret := Secret{value: value}
	if err != nil || !ActionToken(secret) {
		secret.Clear()
		return Secret{}, errActionCredential
	}
	return secret, nil
}

func hubSpotSlotMAC(key []byte, purpose string, value []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("beacon/hubspot-write/v1/" + purpose + "\x00"))
	mac.Write(value)
	return mac.Sum(nil)
}

func validHubSpotSeal(key, sealed []byte) bool {
	return len(key) == 32 && len(sealed) > 2*sha256.Size && hmac.Equal(sealed[:sha256.Size], hubSpotSlotMAC(key, "sealed", sealed[sha256.Size:]))
}

// HubSpotWriteMatches checks for reuse without opening the write credential.
func (s ActionSlot) HubSpotWriteMatches(dir string, candidate Secret, key []byte) (bool, error) {
	_, file, ok := s.location(true)
	if !ok || s.Kind != "hubspot.write" || !ActionToken(candidate) || len(key) != 32 {
		return false, errActionCredential
	}
	if _, err := os.Lstat(filepath.Join(dir, "write-"+s.Name+".sealed")); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	sealed, err := vault.LoadSealed(dir, file)
	if err != nil || !validHubSpotSeal(key, sealed) {
		return false, errActionCredential
	}
	return hmac.Equal(sealed[sha256.Size:2*sha256.Size], hubSpotSlotMAC(key, "candidate", candidate.value)), nil
}

func slotAAD(b vault.Binding) []byte {
	aad := writeBinding(b)
	if b.Use != "" {
		aad = append(aad, '\x00')
		aad = append(aad, b.Use...)
	}
	return aad
}

const ActionSlotUnconfirmed = "unconfirmed"

// ActionSlotStatusLabel is for display only; structured output keeps the code.
func ActionSlotStatusLabel(status string) string {
	switch status {
	case ActionSlotUnconfirmed:
		return "stored, not confirmed"
	case "", "not_checked":
		return "not checked"
	default:
		return status
	}
}

func (s ActionSlot) receiptPath(dir string) string {
	return filepath.Join(dir, "provider-slot-"+s.Name+".receipt")
}

func (s ActionSlot) noteReceipt(dir, stamp string) string {
	if stamp != "" && statefile.WritePrivate(s.receiptPath(dir), []byte(stamp)) == nil {
		return "saved"
	}
	return ActionSlotUnconfirmed
}

func (s ActionSlot) hasReceipt(dir, stamp string) bool {
	if stamp == "" {
		return false
	}
	f, err := statefile.OpenPrivate(s.receiptPath(dir), os.O_RDONLY)
	if err != nil {
		return false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(len(stamp)+1)))
	return err == nil && string(data) == stamp
}

// ActionSlotStatuses reports advisory save receipts. Read slots share one
// local vault open; write slots still use sealed-file metadata only.
func ActionSlotStatuses(dir string, slots []ActionSlot) []string {
	statuses := make([]string, len(slots))
	var bindings []vault.Binding
	var indices []int
	for i, s := range slots {
		statuses[i] = "not_saved"
		if dir == "" {
			continue // provider show --file has no associated vault
		}
		if b, _, ok := s.location(false); ok {
			indices, bindings = append(indices, i), append(bindings, b)
		} else if _, file, ok := s.location(true); ok {
			if stamp := s.writeStamp(dir, file); stamp != "" {
				statuses[i] = ActionSlotUnconfirmed
				if s.hasReceipt(dir, stamp) {
					statuses[i] = "saved"
				}
			}
		}
	}
	if len(bindings) == 0 {
		return statuses
	}
	// A missing database establishes absence; an unreadable database does not.
	if _, err := os.Lstat(filepath.Join(dir, "unattended.kdbx")); errors.Is(err, os.ErrNotExist) {
		return statuses
	}
	receipts, err := vault.ActionReadReceipts(dir, bindings)
	for j, b := range bindings {
		i := indices[j]
		if stamp, exists := receipts[b]; err != nil || exists {
			statuses[i] = ActionSlotUnconfirmed
			if err == nil && slots[i].hasReceipt(dir, stamp) {
				statuses[i] = "saved"
			}
		}
	}
	return statuses
}

func (s ActionSlot) SaveStatus(dir string) string { return ActionSlotStatuses(dir, []ActionSlot{s})[0] }

func (s ActionSlot) writeStamp(dir, file string) string {
	name := "write-" + strings.TrimPrefix(file, "slot:") + ".sealed"
	info, err := statefile.CheckPrivate(filepath.Join(dir, name), 0o600)
	if err != nil {
		return ""
	}
	b := s.Binding
	binding := name + "\x00" + s.Name + "\x00" + s.Kind + "\x00" + b.Origin + "\x00" + b.Account + "\x00" + b.Workspace
	sum := sha256.Sum256([]byte(binding + "\x00" + info.ModTime().UTC().String()))
	return hex.EncodeToString(sum[:])
}
