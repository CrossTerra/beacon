package vault

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/tobischo/gokeepasslib/v3"

	"github.com/CrossTerra/beacon/internal/statefile"
)

var testPairing = SignalPair{Origin: "https://signal.fixture.test", Person: "act_01m6a6ft00e40r2081040g2081",
	ApprovalActor: "act_01m6a6ft00e40r2081040g2082", CollectorActor: "act_01m6a6ft00e40r2081040g2083",
	AssistantActor: "act_01m6a6ft00e40r2081040g2084", CollectorAccount: "collector", Activation: [32]byte{1}}

func pairingTestKey(tag, fill byte) []byte {
	return []byte("sig_01m6a6ft00e40r2081040g208" + string(tag) + "_" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32)))
}

func pairingTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := Create(dir); err != nil {
		t.Fatal(err)
	}
	f, err := statefile.LockInstance(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := statefile.CloseInstance(dir, f); err != nil {
		t.Fatal(err)
	}
	return dir
}

func pairingTestUpdate(t *testing.T, dir string) *SignalPairUpdate {
	t.Helper()
	lock, err := statefile.LockOffline(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Close() })
	u, err := BeginSignalPair(lock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(u.Close)
	return u
}

func TestSignalPairingCommitAndAssistantRead(t *testing.T) {
	dir := pairingTestDir(t)
	p := testPairing
	bindings, err := p.bindings()
	if err != nil {
		t.Fatal(err)
	}
	agent := SignalAssistantBinding(p.Origin, p.Person, p.AssistantActor)
	app, collector, assistant := pairingTestKey('5', 'a'), pairingTestKey('6', 'c'), pairingTestKey('7', 's')
	t.Run("one replacement", func(t *testing.T) {
		u := pairingTestUpdate(t, dir)
		renamed := 0
		unchanged, err := u.CommitPairing(t.Context(), p, app, collector, p.AssistantActor, assistant, SignalPairCommit{
			Prepare: func(exists bool) error {
				if exists {
					t.Fatal("blank vault appeared already paired")
				}
				return nil
			},
			Check:   func() error { return nil },
			Renamed: func() error { renamed++; return nil },
		})
		if err != nil || unchanged || renamed != 1 {
			t.Fatalf("three-slot commit did not publish one replacement: %v", err)
		}
	})
	for i, want := range [][]byte{app, collector} {
		if got, err := ReadSignalPair(dir, p, bindings[i]); err != nil || got != string(want) {
			t.Fatal("one of the prepared credentials is missing")
		}
	}
	if got, err := ReadSignalAssistant(t.Context(), dir, agent, &p); err != nil || got != string(assistant) {
		t.Fatal("the assistant credential is missing")
	}
	if _, err := ReadSignalAssistant(t.Context(), dir, bindings[0], &p); !errors.Is(err, ErrConflict) {
		t.Fatal("assistant reader accepted the approval slot")
	}
	if _, err := ReadSignalAssistant(t.Context(), dir, agent, nil); !errors.Is(err, ErrConflict) {
		t.Fatal("assistant reader bypassed activation")
	}
	if _, err := Get(dir, agent); !errors.Is(err, ErrConflict) {
		t.Fatal("generic Get accessed a reserved slot")
	}
	if err := Put(dir, agent, string(collector)); !errors.Is(err, ErrConflict) {
		t.Fatal("generic Put accessed a reserved slot")
	}
	if err := PutMissing(dir, agent, string(collector)); !errors.Is(err, ErrConflict) {
		t.Fatal("generic PutMissing accessed a reserved slot")
	}
	u, err := openSignalPair(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	g := beaconGroup(u.db)
	for i := range g.Entries {
		if matchesBinding(&g.Entries[i], agent) {
			g.Entries = append(g.Entries[:i], g.Entries[i+1:]...)
			break
		}
	}
	if err := u.db.LockProtectedEntries(); err != nil {
		t.Fatal(err)
	}
	if err := save(dir, u.db, u.base, u.info); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSignalAssistant(t.Context(), dir, agent, &p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing prepared assistant slot did not read as absent")
	}
	if err := CheckSignalPairActivation(t.Context(), dir, p); !errors.Is(err, ErrConflict) {
		t.Fatal("service activation no longer refused the incomplete pair")
	}
}

func TestSignalPairingExistingRejectsAssistantOnly(t *testing.T) {
	p := testPairing
	db := gokeepasslib.NewDatabase()
	putSignalAssistant(beaconGroup(db), nil, SignalAssistantBinding(p.Origin, p.Person, p.AssistantActor), pairingTestKey('7', 's'), "")
	u := &SignalPairUpdate{db: db}
	for _, expected := range []*SignalPair{nil, &p} {
		if complete, err := u.Existing(expected); complete || !errors.Is(err, ErrConflict) {
			t.Fatal("a lone assistant slot was not refused")
		}
	}
}

func TestReadLegacySignalAssistantBinding(t *testing.T) {
	p := testPairing
	bound := SignalAssistantBinding(p.Origin, p.Person, p.AssistantActor)
	otherOrigin := SignalAssistantBinding("https://other.fixture.test", p.Person, p.AssistantActor)
	otherPerson := SignalAssistantBinding(p.Origin, p.ApprovalActor, p.AssistantActor)
	samePerson := SignalAssistantBinding(p.Origin, p.Person, p.CollectorActor)
	appActor := SignalAssistantBinding(p.Origin, p.Person, p.ApprovalActor)
	for _, tc := range []struct {
		name  string
		slots []Binding
		want  error
	}{
		{"none", nil, os.ErrNotExist},
		{"one", []Binding{bound}, nil},
		{"two for same origin and person", []Binding{bound, samePerson}, ErrAmbiguous},
		{"duplicate slot", []Binding{bound, bound}, ErrAmbiguous},
		{"other origin", []Binding{otherOrigin}, ErrConflict},
		{"other person", []Binding{otherPerson}, ErrConflict},
		{"unrelated slot beside match", []Binding{bound, otherOrigin, otherPerson}, ErrConflict},
		{"approval app actor", []Binding{appActor}, ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := pairingTestDir(t)
			u, err := openSignalPair(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			for i, b := range tc.slots {
				putSignalAssistant(beaconGroup(u.db), nil, b, pairingTestKey('5'+byte(i), 'a'+byte(i)), "")
			}
			if err := u.db.LockProtectedEntries(); err != nil {
				t.Fatal(err)
			}
			if err := save(dir, u.db, u.base, u.info); err != nil {
				t.Fatal(err)
			}
			actor, value, err := ReadLegacySignalAssistant(t.Context(), dir, p.Origin, p.Person, p.ApprovalActor)
			if !errors.Is(err, tc.want) {
				t.Fatalf("lookup error = %v; want %v", err, tc.want)
			}
			if tc.want == nil && (actor != p.AssistantActor || value != string(pairingTestKey('5', 'a'))) || tc.want != nil && (actor != "" || value != "") {
				t.Fatal("unexpected lookup result")
			}
		})
	}
}

func TestSignalPairingLegacyCommitOnlyReplacesIssuedSlots(t *testing.T) {
	dir := pairingTestDir(t)
	p := testPairing
	collector := SignalCollectorBinding(p.Origin, p.CollectorAccount)
	app := SignalRecordBinding(p.Origin, p.ApprovalActor)
	assistant := SignalAssistantBinding(p.Origin, p.Person, p.AssistantActor)
	const originalCollector = "fixture-admin-granted-key"
	if err := Put(dir, collector, originalCollector); err != nil {
		t.Fatal(err)
	}
	appKey, assistantKey := pairingTestKey('5', 'a'), pairingTestKey('7', 's')
	refused := errors.New("fixture interruption")
	commit := func(t *testing.T, check func() error) error {
		t.Helper()
		u := pairingTestUpdate(t, dir)
		return u.CommitLegacySignal(t.Context(), p.Origin, p.Person, p.ApprovalActor, p.AssistantActor, collector, appKey, assistantKey, SignalPairCommit{
			Prepare: func(bool) error { return nil }, Check: check,
		})
	}
	t.Run("interrupted", func(t *testing.T) {
		if err := commit(t, func() error { return refused }); !errors.Is(err, refused) {
			t.Fatal("the interrupted commit did not fail")
		}
		if _, err := Get(dir, app); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("a failed commit exposed its app key")
		}
		if _, err := ReadSignalAssistant(t.Context(), dir, assistant, nil); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("a failed commit exposed its assistant key")
		}
	})
	t.Run("committed", func(t *testing.T) {
		if err := commit(t, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		if got, err := Get(dir, collector); err != nil || got != originalCollector {
			t.Fatal("legacy collector was changed")
		}
		if got, err := Get(dir, app); err != nil || got != string(appKey) {
			t.Fatal("new app key was not saved")
		}
		if got, err := ReadSignalAssistant(t.Context(), dir, assistant, nil); err != nil || got != string(assistantKey) {
			t.Fatal("new assistant key was not saved")
		}
	})
}
