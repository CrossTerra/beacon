package vault

import (
	"errors"
	"os"
	"testing"

	"github.com/tobischo/gokeepasslib/v3"
)

func TestAttentionVaultRefusesAmbiguousOrAliasedEntry(t *testing.T) {
	b := SignalAttentionBinding("https://signal.fixture.test", "act_01m6a6ft00e40r2081040g2081", "act_01m6a6ft00e40r2081040g2082")
	const value = "synthetic-reader"
	for _, tc := range []struct {
		name string
		edit func(root, beacon *gokeepasslib.Group)
		want error
	}{
		{"exact", func(_, _ *gokeepasslib.Group) {}, nil},
		{"missing", func(_, g *gokeepasslib.Group) { g.Entries = nil }, os.ErrNotExist},
		{"duplicate_group", func(root, _ *gokeepasslib.Group) {
			root.Groups = append(root.Groups, gokeepasslib.Group{Name: "Beacon"})
		}, ErrAmbiguous},
		{"duplicate_entry", func(_, g *gokeepasslib.Group) {
			g.Entries = append(g.Entries, g.Entries[0].Clone())
		}, ErrAmbiguous},
		{"duplicate_field", func(_, g *gokeepasslib.Group) {
			g.Entries[0].Values = append(g.Entries[0].Values, entryValue("beacon.account", "other"))
		}, ErrAmbiguous},
		{"only_hidden", func(root, g *gokeepasslib.Group) { root.Entries, g.Entries = g.Entries, nil }, ErrAmbiguous},
		{"different_role_same_secret", func(_, g *gokeepasslib.Group) {
			g.Entries = append(g.Entries, newBoundEntry(SignalCollectorBinding(b.Origin, "collector"), value))
		}, ErrConflict},
		{"unprotected", func(_, g *gokeepasslib.Group) { g.Entries[0].Get("Password").Value.Protected.Bool = false }, ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := gokeepasslib.NewDatabase()
			g := beaconGroup(db)
			g.Entries = []gokeepasslib.Entry{newBoundEntry(b, value)}
			tc.edit(&db.Content.Root.Groups[0], g)
			got, err := readSignalAttention(db, b)
			if !errors.Is(err, tc.want) || err != nil && got != "" || err == nil && got != value {
				t.Fatal("lookup did not require one protected, dedicated reader entry", err)
			}
		})
	}
}
