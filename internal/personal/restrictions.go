// Package personal shares the collector's restriction observations and the
// browser's separate local confirmations, without sharing credentials.
package personal

import (
	"encoding/json"
	"errors"
	"io"
	"iter"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"

	"github.com/CrossTerra/beacon/internal/statefile"
)

type Binding struct {
	Origin string `json:"origin"`
	Person string `json:"person,omitempty"` // pinned actor ID in paired installs
	Handle string `json:"handle"`           // without @; legacy collectors bind by handle
}

type Store struct {
	Dir string
	Binding
	afterConfirmLock func() // test seam: runs while SetConfirmed holds the lock
}

const confirmed = "personal-confirmations.json"
const confirmLock = "personal-confirmations.lock"
const observed = "personal-restrictions.json"
const maxStems = 64
const maxRecordBytes = 96 << 10 // even 64 JSON-escaped 200-byte stems fit
const observationVersion = 1

var errState = errors.New("personal restriction state unavailable")

type record struct {
	Binding
	Stems   []string `json:"stems"`
	Version int      `json:"version,omitempty"`
}

func (s Store) Configured() bool { return s.Dir != "" && s.Origin != "" && s.Handle != "" }

func (s Store) read(name string) ([]string, error) {
	if !s.Configured() {
		return nil, errState
	}
	if _, err := statefile.CheckPrivate(s.Dir, os.ModeDir|0o700); err != nil {
		return nil, err
	}
	f, err := statefile.OpenPrivate(filepath.Join(s.Dir, name), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRecordBytes+1))
	var r struct {
		Binding
		Stems   json.RawMessage `json:"stems"`
		Version int             `json:"version"`
	}
	var stems []string
	if err != nil || len(b) > maxRecordBytes || json.Unmarshal(b, &r) != nil || r.Origin == "" || r.Handle == "" ||
		json.Unmarshal(r.Stems, &stems) != nil || len(stems) > maxStems ||
		(r.Version != 0 && (name != observed || r.Version != observationVersion)) {
		return nil, errState
	}
	for i, stem := range stems {
		if !r.Binding.validStem(stem) || slices.Contains(stems[:i], stem) {
			return nil, errState
		}
	}
	if r.Binding != s.Binding || name == observed && r.Version == 0 {
		// Old snapshots advertised stems without checking which subjects they governed.
		return nil, nil
	}
	return stems, nil
}

func (s Store) write(name string, stems []string) error {
	r := record{Binding: s.Binding, Stems: stems}
	if name == observed {
		r.Version = observationVersion
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return statefile.WritePrivate(filepath.Join(s.Dir, name), b)
}

func (s Store) Confirmed() ([]string, error) { return s.read(confirmed) }
func (s Store) Observed() ([]string, error)  { return s.read(observed) }

// Observe stores only stems that govern a local subject and name the bound
// person. This file is for display, not send permission. A failed restriction
// read supplies no prefixes.
func (s Store) Observe(restricted Restrictions, subjects iter.Seq[string]) error {
	var stems []string
	if !s.Configured() {
		return errState
	}
	if len(restricted) > 0 && subjects != nil {
		for subject := range subjects {
			if stem := s.GoverningStem(restricted, subject); stem != "" && !slices.Contains(stems, stem) {
				stems = append(stems, stem)
				if len(stems) == maxStems {
					break
				}
			}
		}
	}
	slices.Sort(stems)
	prior, err := s.Observed()
	if err == nil && slices.Equal(prior, stems) {
		return err
	}
	if _, err := statefile.CheckPrivate(s.Dir, os.ModeDir|0o700); err != nil {
		return err
	}
	return s.write(observed, stems)
}

// Allows reads the current local confirmation for the exact governing stem,
// including revocations made while the collector is running.
func (s Store) Allows(stem string) bool {
	stems, err := s.Confirmed()
	return err == nil && slices.Contains(stems, stem)
}

// SetConfirmed changes only the local record. The review service calls it to confirm only after verifying the
// separate assertion; beacon restrictions remove calls it to remove. A lock file serializes the two processes.
func (s Store) SetConfirmed(stem string, enable bool) error {
	if !s.validStem(stem) {
		return errState
	}
	unlock, err := s.lockConfirmations()
	if err != nil {
		return err
	}
	defer unlock()
	if s.afterConfirmLock != nil {
		s.afterConfirmLock()
	}
	stems, err := s.Confirmed()
	if err != nil {
		return err
	}
	if i := slices.Index(stems, stem); enable && i == -1 {
		if len(stems) == maxStems {
			return errState
		}
		stems = append(stems, stem)
	} else if !enable && i >= 0 {
		stems = slices.Delete(stems, i, i+1)
	} else {
		return nil
	}
	return s.write(confirmed, stems)
}

func (s Store) lockConfirmations() (func(), error) {
	if !s.Configured() {
		return nil, errState
	}
	if _, err := statefile.CheckPrivate(s.Dir, os.ModeDir|0o700); err != nil {
		return nil, err
	}
	f, err := statefile.OpenPrivate(filepath.Join(s.Dir, confirmLock), os.O_RDWR|os.O_CREATE)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
