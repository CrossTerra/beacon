package vault

import (
	"context"
	"crypto/subtle"
	"os"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/tobischo/gokeepasslib/v3"
)

const attentionService = "signal-attention"

// SignalAttentionBinding names a dedicated reader slot, never a personal, collector or record key.
// person and reader are independently validated Signal actor IDs (neither can contain a colon).
func SignalAttentionBinding(origin, person, reader string) Binding {
	return Binding{Service: attentionService, Origin: origin, Account: person + ":" + reader, Use: "read"}
}

// ReadPairedSignalAttention returns only the dedicated reader key after checking activation
// and ruling out aliases in the same vault snapshot.
func ReadPairedSignalAttention(ctx context.Context, dir string, pair SignalPair, reader string) (string, error) {
	if !approval.ValidID(reader, "act") || reader == pair.Person || reader == pair.ApprovalActor || reader == pair.CollectorActor {
		return "", ErrConflict
	}
	b := SignalAttentionBinding(pair.Origin, pair.Person, reader)
	var value string
	if err := inspectActiveSignalPair(ctx, dir, pair, func(db *gokeepasslib.Database) error {
		var err error
		value, err = readSignalAttention(db, b)
		return err
	}); err != nil {
		return "", err
	}
	return value, nil
}

func readSignalAttention(db *gokeepasslib.Database, b Binding) (string, error) {
	roots := db.Content.Root.Groups
	var group *gokeepasslib.Group
	for i := range roots[0].Groups {
		g := &roots[0].Groups[i]
		if g.Name == "Beacon" {
			if group != nil {
				return "", ErrAmbiguous
			}
			group = g
		}
	}
	var reader *gokeepasslib.Entry
	var entries []*gokeepasslib.Entry
	var scan func([]gokeepasslib.Group) error
	scan = func(groups []gokeepasslib.Group) error {
		for i := range groups {
			g := &groups[i]
			for j := range g.Entries {
				e := &g.Entries[j]
				entries = append(entries, e)
				// Do not let a duplicate field hide a candidate from exact binding lookup.
				for _, v := range e.Values {
					if v.Key == "beacon.service" && v.Value.Content == attentionService && duplicateEntryFields(e) {
						return ErrAmbiguous
					}
				}
				if !matchesBinding(e, b) {
					continue
				}
				if reader != nil || g != group {
					return ErrAmbiguous
				}
				reader = e
			}
			if err := scan(g.Groups); err != nil {
				return err
			}
		}
		return nil
	}
	if err := scan(roots); err != nil {
		return "", err
	}
	if reader == nil {
		return "", os.ErrNotExist
	}
	password := reader.Get("Password")
	if password == nil || !password.Value.Protected.Bool || password.Value.Content == "" ||
		reader.Get(pairPerson) != nil || reader.Get(pairActor) != nil || reader.Get(pairCommit) != nil {
		return "", ErrConflict
	}
	// A known alias is not a dedicated credential, even if it has the right binding labels.
	// No other secret is returned to the host; this check stays inside the vault lookup.
	for _, e := range entries {
		if e == reader {
			continue
		}
		for _, v := range e.Values {
			if v.Key == "Password" && subtle.ConstantTimeCompare([]byte(password.Value.Content), []byte(v.Value.Content)) == 1 {
				return "", ErrConflict
			}
		}
	}
	return password.Value.Content, nil
}
