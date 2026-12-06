package outbox

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const sweepFile = "resolution-sweep.json"

// ResolutionSweep is the shared budget across source loops. Seen is reset only when the UTC day
// advances. Last rotates each source's scan so still-open work does not starve later asks.
type ResolutionSweep struct {
	Day  string            `json:"day"`
	Seen map[string]bool   `json:"seen"`
	Last map[string]string `json:"last"`
}

func (o *Outbox) ResolutionSweep(now time.Time) (ResolutionSweep, error) {
	s := ResolutionSweep{}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(o.path), sweepFile))
	if err == nil {
		if json.Unmarshal(data, &s) != nil || s.Seen == nil || s.Last == nil {
			return s, errors.New("outbox: invalid resolution sweep budget")
		}
		if _, err := time.Parse(time.DateOnly, s.Day); err != nil {
			return s, errors.New("outbox: invalid resolution sweep day")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return s, err
	}
	if day := now.UTC().Format(time.DateOnly); day > s.Day {
		s.Day, s.Seen = day, map[string]bool{}
	}
	if s.Last == nil {
		s.Last = map[string]string{}
	}
	return s, nil
}

// SaveResolutionSweep reserves each attempt on disk before the provider read. The outbox writer lock serializes it.
func (o *Outbox) SaveResolutionSweep(s ResolutionSweep) error {
	if o.file == nil {
		return errors.New("outbox: resolution sweep needs the writer lock")
	}
	dir := filepath.Dir(o.path)
	f, err := os.CreateTemp(dir, ".resolution-sweep-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(s)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, sweepFile)); err != nil {
		return err
	}
	return SyncDir(dir)
}
