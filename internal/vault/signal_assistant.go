package vault

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"os"
	"strings"

	"github.com/tobischo/gokeepasslib/v3"

	"github.com/CrossTerra/beacon/internal/signalpeer"
	"github.com/CrossTerra/beacon/internal/statefile"
)

const assistantService = "signal-assistant"
const assistantCommit = "beacon.signal.assistant.commit"

func SignalAssistantBinding(origin, person, actor string) Binding {
	return Binding{Service: assistantService, Origin: origin, Account: person + ":" + actor, Use: "assistant"}
}

func validAssistant(person, app, collector, assistant string) bool {
	return statefile.ValidID(assistant, "act") && assistant != person && assistant != app && assistant != collector
}

// A single canonical slot is allowed for each Signal role, including after rotation.
func signalSlot(db *gokeepasslib.Database, b Binding) (*gokeepasslib.Group, *gokeepasslib.Entry, error) {
	return selectSignalSlot(db, b.Service, func(e *gokeepasslib.Entry) bool {
		return matchesBinding(e, b)
	})
}

func selectSignalSlot(db *gokeepasslib.Database, service string, valid func(*gokeepasslib.Entry) bool) (*gokeepasslib.Group, *gokeepasslib.Entry, error) {
	roots := db.Content.Root.Groups
	var group *gokeepasslib.Group
	for i := range roots[0].Groups {
		if g := &roots[0].Groups[i]; g.Name == "Beacon" {
			if group != nil {
				return nil, nil, ErrAmbiguous
			}
			group = g
		}
	}
	var found *gokeepasslib.Entry
	var scan func([]gokeepasslib.Group) error
	scan = func(groups []gokeepasslib.Group) error {
		for i := range groups {
			g := &groups[i]
			for j := range g.Entries {
				e := &g.Entries[j]
				for _, v := range e.Values {
					if v.Key != "beacon.service" || v.Value.Content != service {
						continue
					}
					if duplicateEntryFields(e) {
						return ErrAmbiguous
					}
					password := e.Get("Password")
					if g != group || !valid(e) || password == nil || !password.Value.Protected.Bool || password.Value.Content == "" {
						return ErrConflict
					}
					if found != nil {
						return ErrAmbiguous
					}
					found = e
				}
			}
			if err := scan(g.Groups); err != nil {
				return err
			}
		}
		return nil
	}
	err := scan(roots)
	return group, found, err
}

func findSignalAssistant(db *gokeepasslib.Database, b Binding) (*gokeepasslib.Entry, error) {
	_, e, err := selectSignalSlot(db, assistantService, func(e *gokeepasslib.Entry) bool {
		return assistantEntryBinding(e, b.Origin) == b
	})
	return e, err
}

// assistantEntryBinding is shared with the pinned lookup used for rotation. The slot scanner
// separately checks uniqueness, group, duplicate fields and password protection.
func assistantEntryBinding(e *gokeepasslib.Entry, origin string) Binding {
	person, actor, ok := strings.Cut(e.GetContent("beacon.account"), ":")
	b := SignalAssistantBinding(origin, person, actor)
	if !ok || !statefile.ValidID(person, "act") || !validAssistant(person, "", "", actor) || !matchesBinding(e, b) ||
		!SignalKeyFormat([]byte(e.GetPassword())) || e.Get(pairPerson) != nil || e.Get(pairActor) != nil || e.Get(pairCommit) != nil {
		return Binding{}
	}
	return b
}

func assistantDigest(b Binding, commit, secret string) string {
	sum := sha256.Sum256([]byte(b.Origin + "\x00" + b.Account + "\x00" + commit + "\x00" + secret))
	return hex.EncodeToString(sum[:])
}

func putSignalAssistant(g *gokeepasslib.Group, e *gokeepasslib.Entry, b Binding, secret []byte, commit string) {
	value := string(secret)
	digest := assistantDigest(b, commit, value)
	if e == nil {
		entry := newBoundEntry(b, value)
		entry.Values = append(entry.Values, entryValue(assistantCommit, digest))
		g.Entries = append(g.Entries, entry)
		return
	}
	setPassword(e, value)
	setSignalField(e, assistantCommit, digest)
}

func setSignalField(e *gokeepasslib.Entry, name, value string) {
	for i := range e.Values {
		if e.Values[i].Key == name {
			e.Values[i].Value.Content = value
			return
		}
	}
	e.Values = append(e.Values, entryValue(name, value))
}

func (p SignalPair) checkAssistant(db *gokeepasslib.Database, commit string) bool {
	return p.validateAssistant(db, commit) == nil
}

func (p SignalPair) validateAssistant(db *gokeepasslib.Database, commit string) error {
	if p.AssistantActor == "" {
		return nil
	}
	b := SignalAssistantBinding(p.Origin, p.Person, p.AssistantActor)
	e, err := findSignalAssistant(db, b)
	if err != nil {
		return err
	}
	if e == nil {
		return os.ErrNotExist
	}
	if e.GetContent(assistantCommit) != assistantDigest(b, commit, e.GetPassword()) || signalAliases(db, []*gokeepasslib.Entry{e}, []byte(e.GetPassword())) {
		return ErrConflict
	}
	return nil
}

func distinctSignalKeys(app, collector, agent []byte) bool {
	return subtle.ConstantTimeCompare(app, collector) == 0 && subtle.ConstantTimeCompare(app, agent) == 0 && subtle.ConstantTimeCompare(collector, agent) == 0
}

func signalAliases(db *gokeepasslib.Database, except []*gokeepasslib.Entry, secrets ...[]byte) bool {
	var scan func([]gokeepasslib.Group) bool
	scan = func(groups []gokeepasslib.Group) bool {
		for i := range groups {
			g := &groups[i]
		entries:
			for j := range g.Entries {
				e := &g.Entries[j]
				for _, x := range except {
					if e == x {
						continue entries
					}
				}
				for _, v := range e.Values {
					for _, secret := range secrets {
						if v.Key == "Password" && len(secret) != 0 && subtle.ConstantTimeCompare([]byte(v.Value.Content), secret) == 1 {
							return true
						}
					}
				}
			}
			if scan(g.Groups) {
				return true
			}
		}
		return false
	}
	return scan(db.Content.Root.Groups)
}

// ReadSignalAssistant returns only the dedicated assistant slot. For a prepared instance the
// caller supplies its current, journal-checked pair; legacy callers use their installed pins.
func ReadSignalAssistant(ctx context.Context, dir string, b Binding, pair *SignalPair) (string, error) {
	if b.Service != assistantService || b.Use != "assistant" {
		return "", ErrConflict
	}
	var value string
	read := func(db *gokeepasslib.Database) error {
		e, err := findSignalAssistant(db, b)
		if err != nil {
			return err
		}
		if e == nil {
			return os.ErrNotExist
		}
		commit := ""
		if pair != nil {
			bindings, _ := pair.bindings() // already validated by inspectSignalPairSnapshot
			_, entries, err := pairSlots(db, bindings, [2][]byte{})
			if err != nil || entries[0] == nil {
				return ErrConflict
			}
			commit = entries[0].GetContent(pairCommit)
		}
		password := e.GetPassword()
		if e.GetContent(assistantCommit) != assistantDigest(b, commit, password) || signalAliases(db, []*gokeepasslib.Entry{e}, []byte(password)) {
			return ErrConflict
		}
		value = password
		return nil
	}
	if pair != nil {
		if err := inspectSignalPairSnapshot(ctx, dir, *pair, read, true); err != nil {
			return "", err
		}
		return value, nil
	}
	u, err := openSignalPair(dir)
	if err != nil {
		return "", err
	}
	defer u.Close()
	if err := read(u.db); err != nil {
		return "", err
	}
	if err := checkPairKey(ctx, dir, u.key); err != nil {
		return "", err
	}
	if checkDatabaseBase(dir, u.base, u.info) != nil {
		return "", ErrConflict
	}
	return value, nil
}

func (u *SignalPairUpdate) HasLegacySignalCollector(b Binding) bool {
	_, e, err := signalSlot(u.db, b)
	return err == nil && e != nil && e.Get(pairPerson) == nil && e.Get(pairActor) == nil && e.Get(pairCommit) == nil
}

// ReadLegacySignalAssistant resolves a standalone assistant binding from a single read-only
// snapshot. Origin, person and approval-app actor must come from installed approval settings.
func ReadLegacySignalAssistant(ctx context.Context, dir, origin, person, app string) (actor, secret string, err error) {
	return inspectLegacySignalAssistant(ctx, dir, origin, person, app, nil)
}

// CheckLegacySignalPairing checks the assistant and approval-app slots in one vault
// snapshot without releasing a key. False with no error means the assistant slot is absent.
func CheckLegacySignalPairing(ctx context.Context, dir, origin, person, app string) (bool, error) {
	found := false
	_, _, err := inspectLegacySignalAssistant(ctx, dir, origin, person, app, func(u *SignalPairUpdate, assistant *gokeepasslib.Entry) error {
		if assistant == nil {
			return nil
		}
		_, entry, err := signalSlot(u.db, SignalRecordBinding(origin, app))
		if err != nil || entry == nil || entry.Get(pairPerson) != nil || entry.Get(pairActor) != nil || entry.Get(pairCommit) != nil ||
			!SignalKeyFormat([]byte(entry.GetPassword())) {
			return ErrConflict
		}
		found = true
		return nil
	})
	return found && err == nil, err
}

func inspectLegacySignalAssistant(ctx context.Context, dir, origin, person, app string, inspect func(*SignalPairUpdate, *gokeepasslib.Entry) error) (actor, secret string, err error) {
	if _, err := signalpeer.OriginHost(origin); err != nil || !statefile.ValidID(person, "act") || !statefile.ValidID(app, "act") || app == person {
		return "", "", ErrConflict
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	u, err := openSignalPair(dir)
	if err != nil {
		return "", "", err
	}
	defer u.Close()
	var b Binding
	_, e, err := selectSignalSlot(u.db, assistantService, func(e *gokeepasslib.Entry) bool {
		b = assistantEntryBinding(e, origin)
		candidate, matches := strings.CutPrefix(b.Account, person+":")
		if b == (Binding{}) || !matches || !validAssistant(person, app, "", candidate) {
			return false
		}
		actor = candidate
		return true
	})
	if err != nil {
		return "", "", err
	}
	if e == nil && inspect == nil {
		return "", "", os.ErrNotExist
	}
	if e != nil {
		secret = e.GetPassword()
		if e.GetContent(assistantCommit) != assistantDigest(b, "", secret) || signalAliases(u.db, []*gokeepasslib.Entry{e}, []byte(secret)) {
			return "", "", ErrConflict
		}
	}
	if inspect != nil {
		if err := inspect(u, e); err != nil {
			return "", "", err
		}
		secret = "" // A diagnostic never receives the bearer.
	}
	if err := checkPairKey(ctx, dir, u.key); err != nil {
		return "", "", err
	}
	if checkDatabaseBase(dir, u.base, u.info) != nil {
		return "", "", ErrConflict
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	return actor, secret, nil
}

// CommitLegacySignal changes only the app and assistant entries. The configured collector is
// neither used for verification nor mutated, and the caller rechecks nonsecret local pins.
func (u *SignalPairUpdate) CommitLegacySignal(ctx context.Context, origin, person, app, assistant string, collector Binding, appKey, assistantKey []byte, c SignalPairCommit) error {
	if _, err := signalpeer.OriginHost(origin); err != nil || !statefile.ValidID(person, "act") || !statefile.ValidID(app, "act") || app == person ||
		!validAssistant(person, app, "", assistant) || !SignalKeyFormat(appKey) || !SignalKeyFormat(assistantKey) ||
		subtle.ConstantTimeCompare(appKey, assistantKey) == 1 || collector.Service != "signal-collector" || collector.Origin != origin ||
		c.Prepare == nil || c.Check == nil || u.db == nil || !u.HasLegacySignalCollector(collector) {
		return ErrConflict
	}
	check := func() error {
		if err := u.lock.Check(); err != nil {
			return err
		}
		return checkPairKey(ctx, u.dir, u.key)
	}
	if err := check(); err != nil {
		return err
	}
	if checkDatabaseBase(u.dir, u.base, u.info) != nil {
		return ErrConflict
	}
	b := SignalRecordBinding(origin, app)
	g, appEntry, err := signalSlot(u.db, b)
	if err != nil || appEntry != nil && (appEntry.Get(pairPerson) != nil || appEntry.Get(pairActor) != nil || appEntry.Get(pairCommit) != nil) {
		return ErrConflict
	}
	a := SignalAssistantBinding(origin, person, assistant)
	agent, err := findSignalAssistant(u.db, a)
	if err != nil || agent != nil && (appEntry == nil || agent.GetContent(assistantCommit) != assistantDigest(a, "", agent.GetPassword())) ||
		signalAliases(u.db, []*gokeepasslib.Entry{appEntry, agent}, appKey, assistantKey) {
		return ErrConflict
	}
	if err := c.Prepare(appEntry != nil); err != nil {
		return err
	}
	if appEntry != nil {
		setPassword(appEntry, string(appKey))
	} else {
		g.Entries = append(g.Entries, newBoundEntry(b, string(appKey)))
	}
	putSignalAssistant(g, agent, a, assistantKey, "")
	if u.db.LockProtectedEntries() != nil {
		return ErrUnreadable
	}
	err = saveChecked(u.dir, u.db, u.base, u.info, func() error {
		if err := c.Check(); err != nil {
			return err
		}
		return check()
	}, c.Renamed)
	if errors.Is(err, errBaseChanged) {
		return ErrConflict
	}
	return err
}
