// Package personal shares the collector's restriction observations and the
// browser's separate local confirmations, without sharing credentials.
package personal

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/source"
)

type Binding struct {
	Origin string `json:"origin"`
	Person string `json:"person,omitempty"` // pinned actor ID in paired installs
	Handle string `json:"handle"`           // without @; legacy collectors bind by handle
}

type Store struct {
	Dir string
	Binding
}

const confirmed = "personal-confirmations.json"
const observed = "personal-restrictions.json"

var errState = errors.New("personal restriction state unavailable")

type record struct {
	Binding
	Stems []string `json:"stems"`
}

func (s Store) Configured() bool { return s.Dir != "" && s.Origin != "" && s.Handle != "" }

func (s Store) read(name string) ([]string, error) {
	if !s.Configured() {
		return nil, errState
	}
	if _, err := approval.CheckPrivate(s.Dir, os.ModeDir|0o700); err != nil {
		return nil, err
	}
	f, err := approval.OpenPrivate(filepath.Join(s.Dir, name), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const limit = 4096
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	var r struct {
		Binding
		Stems json.RawMessage `json:"stems"`
	}
	var stems []string
	if err != nil || len(b) > limit || json.Unmarshal(b, &r) != nil || r.Origin == "" || r.Handle == "" ||
		json.Unmarshal(r.Stems, &stems) != nil || len(stems) > len(source.PersonalStems) {
		return nil, errState
	}
	for i, stem := range stems {
		if !slices.Contains(source.PersonalStems, stem) || slices.Contains(stems[:i], stem) {
			return nil, errState
		}
	}
	if r.Binding != s.Binding {
		return nil, nil
	}
	return stems, nil
}

func (s Store) write(name string, stems []string) error {
	b, err := json.Marshal(record{Binding: s.Binding, Stems: stems})
	if err != nil {
		return err
	}
	return approval.WritePrivate(filepath.Join(s.Dir, name), b)
}

func (s Store) Confirmed() ([]string, error) { return s.read(confirmed) }
func (s Store) Observed() ([]string, error)  { return s.read(observed) }

// Observe stores only fixed stems, never upstream strings. This file is for
// display, not send permission. A failed restriction read supplies no prefixes.
func (s Store) Observe(prefixes []string) error {
	var stems []string
	for _, stem := range source.PersonalStems {
		if slices.Contains(prefixes, stem+"*") {
			stems = append(stems, stem)
		}
	}
	prior, err := s.Observed()
	if !s.Configured() || err == nil && slices.Equal(prior, stems) {
		return err
	}
	if _, err := approval.CheckPrivate(s.Dir, os.ModeDir|0o700); err != nil {
		return err
	}
	return s.write(observed, stems)
}

// Allows reads the current local confirmation, including revocations made
// while the collector is running. The collector must independently check Signal.
func (s Store) Allows(stem, subject string) bool {
	if !strings.HasPrefix(subject, stem+s.Handle+":") {
		return false
	}
	stems, err := s.Confirmed()
	return err == nil && slices.Contains(stems, stem)
}

// SetConfirmed changes only the local record. The review service serializes
// these writes and calls this only after verifying the separate assertion.
func (s Store) SetConfirmed(stem string, enable bool) error {
	if !slices.Contains(source.PersonalStems, stem) {
		return errState
	}
	stems, err := s.Confirmed()
	if err != nil {
		return err
	}
	if i := slices.Index(stems, stem); enable && i == -1 {
		stems = append(stems, stem)
	} else if !enable && i >= 0 {
		stems = slices.Delete(stems, i, i+1)
	} else {
		return nil
	}
	return s.write(confirmed, stems)
}
