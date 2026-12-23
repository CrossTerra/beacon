package vault

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/CrossTerra/beacon/internal/statefile"
)

const maxSealed = 4096

var slotName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)

func ValidSlotName(name string) bool {
	return slotName.MatchString(name) && name != "github" && name != "slack" && name != "google"
}

func sealedName(service string) string {
	switch service {
	case "github", "slack", "google":
		return "write-" + service + ".sealed"
	}
	if name, named := strings.CutPrefix(service, "slot:"); named && ValidSlotName(name) {
		return "write-" + name + ".sealed"
	}
	return ""
}

func HasSealed(dir, service string) bool {
	name := sealedName(service)
	if name == "" {
		return false
	}
	info, err := statefile.CheckPrivate(filepath.Join(dir, name), 0o600)
	return err == nil && info.Size() > 0 && info.Size() <= maxSealed
}

func RemoveWriteCredentials(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		stem, prefixed := strings.CutPrefix(name, "write-")
		slot, suffixed := strings.CutSuffix(stem, ".sealed")
		if !prefixed || !suffixed || !(slot == "github" || slot == "slack" || slot == "google" || ValidSlotName(slot)) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return statefile.FlushDirectory(dir)
}

// RemoveGoogleWrite removes only the Google actions ciphertext, without opening it.
func RemoveGoogleWrite(dir string) error {
	if !statefile.HoldsInstance(dir) {
		return ErrConflict
	}
	if err := os.Remove(filepath.Join(dir, sealedName("google"))); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return statefile.FlushDirectory(dir)
}

// StoreSealed writes only an authenticated ciphertext. The write-vault key-check file is not modified.
func StoreSealed(dir, service string, ciphertext []byte) error {
	name := sealedName(service)
	if name == "" || len(ciphertext) == 0 || len(ciphertext) > maxSealed || !statefile.HoldsInstance(dir) {
		return ErrUnreadable
	}
	return writePrivate(dir, name, ciphertext)
}

func LoadSealed(dir, service string) ([]byte, error) {
	name := sealedName(service)
	if name == "" {
		return nil, ErrUnreadable
	}
	f, err := statefile.OpenPrivate(filepath.Join(dir, name), os.O_RDONLY)
	if err != nil {
		return nil, ErrUnreadable
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSealed+1))
	if err != nil || len(b) > maxSealed {
		return nil, ErrUnreadable
	}
	return b, nil
}
