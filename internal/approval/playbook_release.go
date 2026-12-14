package approval

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const playbookRestoreType = "playbook.restored"

var (
	ErrPlaybookBaseMoved = errors.New("playbook base moved")
	ErrPlaybookCurrent   = errors.New("target is the current release")
	ErrPlaybookNotOwner  = errors.New("not a current playbook owner")
	ErrPlaybookLastOwner = errors.New("cannot remove the last owner")
	ErrPlaybookOwners    = errors.New("owner list unchanged or full")
	ErrPlaybookSources   = errors.New("source acknowledgement required")
	ErrPlaybookActor     = errors.New("owner did not resolve to an active person")
	playbookLogCursor    = regexp.MustCompile(`^log_[0-9a-hjkmnp-tv-z]{1,26}$`)
	playbookRoutineName  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

type PlaybookCoolingOff struct{ Until time.Time }

func (e PlaybookCoolingOff) Error() string { return "playbook owner is cooling off" }

// PlaybookOwnerList is the exact state read with the bound app key.
type PlaybookOwnerList struct {
	Base         string               `json:"owner_list"`
	Owners       []string             `json:"owners"`
	CoolingOff   map[string]time.Time `json:"cooling_off"`
	ConfirmAfter time.Time            `json:"-"`
}

func playbookOwnerType(scope string) string {
	switch scope {
	case PlaybookOrg:
		return "org.owners.set"
	case PlaybookEngineering:
		return "role.owners.set"
	}
	return ""
}

func (c *SignalPlaybook) ownerList(ctx context.Context, scope string, at time.Time) (PlaybookOwnerList, error) {
	var state PlaybookOwnerList
	switch scope {
	case PlaybookOrg:
		// The scoped org manifest doesn't project this list. Read only the
		// owner-list event type, from the documented zero cursor, without text.
		q := url.Values{"after": {"log_0"}, "subject": {PlaybookSubject(scope)}, "type": {playbookOwnerType(scope)}, "limit": {"100"}, "text": {"false"}}
		complete := false
		for range 10 {
			var page struct {
				Data []struct {
					Event struct {
						ID, Subject, Type string
						Metadata          PlaybookOwnerList
					}
				}
				Next string
			}
			b, err := c.read(ctx, "/api/log?"+q.Encode(), 2<<20)
			if err != nil || json.Unmarshal(b, &page) != nil || page.Data == nil || len(page.Data) > 100 {
				return state, errPlaybook
			}
			for _, row := range page.Data {
				e := row.Event
				if e.Subject != PlaybookSubject(scope) || e.Type != playbookOwnerType(scope) || !ValidID(e.ID, "evt") {
					return state, errPlaybook
				}
				state = e.Metadata
				state.Base = e.ID
			}
			if len(page.Data) < 100 {
				complete = true
				break
			}
			if !playbookLogCursor.MatchString(page.Next) || page.Next == q.Get("after") {
				return state, errPlaybook
			}
			q.Set("after", page.Next)
		}
		if !complete {
			return state, errPlaybook
		}
	case PlaybookEngineering:
		b, err := c.read(ctx, playbookPath+"?"+url.Values{"scope": {scope}}.Encode(), 2<<20)
		if err != nil || json.Unmarshal(b, &state) != nil {
			return state, errPlaybook
		}
	default:
		return state, errPlaybook
	}
	if state.Base == "" && len(state.Owners) == 0 {
		return state, ErrPlaybookNotOwner
	}
	slices.Sort(state.Owners)
	if !ValidID(state.Base, "evt") || len(state.Owners) < 1 || len(state.Owners) > 50 || len(slices.Compact(slices.Clone(state.Owners))) != len(state.Owners) {
		return state, errPlaybook
	}
	for _, id := range state.Owners {
		if !ValidID(id, "act") {
			return state, errPlaybook
		}
	}
	if !slices.Contains(state.Owners, c.person) {
		return state, ErrPlaybookNotOwner
	}
	if until := state.CoolingOff[c.person]; at.Before(until) {
		state.ConfirmAfter = until
	}
	return state, nil
}

type playbookVersionRef struct {
	ID      string
	Version int64
	SHA256  string
}

type playbookManifest struct {
	Release int64
	Event   string `json:"release_event"`
	Hash    string `json:"manifest_sha256"`
	Items   []playbookVersionRef
}

func (c *SignalPlaybook) release(ctx context.Context, scope string, pin *int64) (playbookManifest, error) {
	q := url.Values{"scope": {scope}}
	if pin != nil {
		q.Set("release", strconv.FormatInt(*pin, 10))
	}
	var m playbookManifest
	b, err := c.read(ctx, playbookPath+"?"+q.Encode(), 2<<20)
	if err != nil || json.Unmarshal(b, &m) != nil || m.Items == nil || !playbookHash.MatchString(m.Hash) ||
		(pin != nil && m.Release != *pin) || m.Release < 0 || (m.Release == 0 && (m.Event != "" || len(m.Items) != 0)) ||
		(m.Release > 0 && !ValidID(m.Event, "evt")) {
		return m, errPlaybook
	}
	canonical, err := releaseManifestStatement(m.Items)
	if err != nil {
		return m, errPlaybook
	}
	raw, err := Canonical(canonical)
	if err != nil || m.Hash != fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) {
		return m, errPlaybook
	}
	return m, nil
}

func releaseManifestStatement(items []playbookVersionRef) ([]any, error) {
	canonical := make([]any, 0, len(items))
	var last string
	for _, item := range items {
		if !ValidID(item.ID, "evt") || item.ID <= last || item.Version < 1 || !playbookHash.MatchString(item.SHA256) {
			return nil, errPlaybook
		}
		last = item.ID
		canonical = append(canonical, Object{"id": item.ID, "version": item.Version, "sha256": item.SHA256})
	}
	return canonical, nil
}

type versionProvenance struct {
	Item   Object
	Author string
	Change struct {
		Why            string
		OutsideDerived *bool `json:"outside_derived"`
		Evidence       []PlaybookEvidence
		Sources        []PlaybookEvidence
	}
}

// The original instruction.set holds the immutable version and provenance,
// even if a later restore removed and then reinstated that version.
func (c *SignalPlaybook) instructionVersions(ctx context.Context, scope, id string, want ...playbookVersionRef) (map[int64]versionProvenance, error) {
	b, err := c.read(ctx, "/api/instructions/history?id="+id, 4<<20)
	var h struct {
		ID       string
		Versions []struct {
			Type, Scope, Proposer string
			Item                  json.RawMessage
			RawChange             json.RawMessage `json:"change"`
		}
	}
	if err != nil || json.Unmarshal(b, &h) != nil || h.ID != id {
		return nil, errPlaybook
	}
	result := make(map[int64]versionProvenance)
	for _, row := range h.Versions {
		if row.Type != "instruction.set" || row.Scope != scope || string(row.Item) == "null" {
			continue
		}
		item, err := ParseObject(row.Item)
		version, _ := item["version"].(int64)
		if !slices.ContainsFunc(want, func(ref playbookVersionRef) bool { return ref.Version == version }) {
			continue
		}
		ref := playbookVersionRef{id, version, ""}
		ref.SHA256, _ = item["sha256"].(string)
		v := versionProvenance{Item: item, Author: row.Proposer}
		if err != nil || !slices.Contains(want, ref) || item["id"] != id || result[version].Item != nil ||
			!ValidID(v.Author, "act") || json.Unmarshal(row.RawChange, &v.Change) != nil || v.Change.OutsideDerived == nil || v.Change.Why == "" {
			return nil, errPlaybook
		}
		binding, err := instructionVersionStatement(scope, id, version, item)
		if err != nil {
			return nil, errPlaybook
		}
		hash, err := digest(binding)
		if err != nil || hash != ref.SHA256 {
			return nil, errPlaybook
		}
		result[version] = v
	}
	for _, ref := range want {
		if ref.Version != 0 && result[ref.Version].Item == nil {
			return nil, errPlaybook
		}
	}
	return result, nil
}

func instructionVersionStatement(scope, id string, version int64, item Object) (Object, error) {
	binding := Object{"subject": PlaybookSubject(scope), "id": id, "version": version, "text": item["text"], "where": item["where"]}
	if name, ok := item["name"].(string); ok && playbookRoutineName.MatchString(name) {
		binding["name"] = name
	} else if item["category"] == "rule" {
		binding["category"] = "rule"
	} else {
		return nil, errPlaybook
	}
	return binding, nil
}

func (c *SignalPlaybook) checkPinnedDocument(ctx context.Context, scope string, target playbookManifest, item Object) error {
	name, ok := item["name"].(string)
	if !ok {
		return nil
	}
	q := url.Values{"name": {name}, "scope": {scope}, "release": {strconv.FormatInt(target.Release, 10)}}
	b, err := c.read(ctx, "/api/routine?"+q.Encode(), 256<<10)
	o, parseErr := ParseObject(b)
	doc, ok := o["document"].(Object)
	if err != nil || parseErr != nil || !ok || o["scope"] != scope || o["release"] != target.Release || o["manifest_sha256"] != target.Hash || doc["scope"] != scope {
		return errPlaybook
	}
	delete(doc, "scope")
	a, errA := Canonical(doc)
	b, errB := Canonical(item)
	if errA != nil || errB != nil || string(a) != string(b) {
		return errPlaybook
	}
	return nil
}

type PlaybookRestoreReview struct {
	Scope                string
	Current, Target      int64
	Base, TargetID, Hash string
	Changes              []ReleaseChange
	NeedsSources         bool
	ConfirmAfter         time.Time
}

func restoreBinding(scope string, target any, base string) Object {
	return Object{"subject": PlaybookSubject(scope), "op": "restore", "target": target, "base": base}
}

func (c *SignalPlaybook) RestoreReview(ctx context.Context, scope string, pin int64, expectedBase, expectedTarget string, at time.Time, prepare bool) (PlaybookRestoreReview, error) {
	if err := capabilityPolicy(ctx).Gate.Require("playbook_restore"); err != nil {
		return PlaybookRestoreReview{}, err
	}
	var out PlaybookRestoreReview
	if PlaybookSubject(scope) == "" || pin < 0 {
		return out, ErrPlaybookNotFound
	}
	state, err := c.ownerList(ctx, scope, at)
	if err != nil {
		return out, err
	}
	if prepare && !state.ConfirmAfter.IsZero() {
		return out, PlaybookCoolingOff{state.ConfirmAfter}
	}
	base, err := c.release(ctx, scope, nil)
	if err != nil {
		return out, err
	}
	if expectedBase != "" && base.Event != expectedBase {
		return out, ErrPlaybookBaseMoved
	}
	if base.Release == pin {
		return out, ErrPlaybookCurrent
	}
	if base.Event == "" {
		return out, ErrPlaybookNotFound
	}
	target, err := c.release(ctx, scope, &pin)
	if err != nil {
		return out, err
	}
	if expectedTarget != "" && target.Event != expectedTarget {
		return out, ErrPlaybookBaseMoved
	}
	var targetID any
	if target.Event != "" {
		targetID = target.Event
	}
	hash, err := digest(restoreBinding(scope, targetID, base.Event))
	if err != nil {
		return out, err
	}
	out = PlaybookRestoreReview{Scope: scope, Current: base.Release, Target: pin, Base: base.Event, TargetID: target.Event, Hash: hash,
		ConfirmAfter: state.ConfirmAfter}
	before, after := make(map[string]playbookVersionRef), make(map[string]playbookVersionRef)
	var ids []string
	for _, ref := range base.Items {
		before[ref.ID] = ref
		ids = append(ids, ref.ID)
	}
	for _, ref := range target.Items {
		after[ref.ID] = ref
		if before[ref.ID].ID == "" {
			ids = append(ids, ref.ID)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		a, b := before[id], after[id]
		if a == b {
			continue
		}
		versions, err := c.instructionVersions(ctx, scope, id, a, b)
		if err != nil {
			return PlaybookRestoreReview{}, err
		}
		old, reinstated := versions[a.Version], versions[b.Version]
		if err := c.checkPinnedDocument(ctx, scope, target, reinstated.Item); err != nil {
			return PlaybookRestoreReview{}, err
		}
		delta := Object{"before": nil, "after": nil}
		if old.Item != nil {
			delta["before"] = old.Item
		}
		if reinstated.Item != nil {
			delta["after"] = reinstated.Item
		}
		raw, err := Canonical(delta)
		if err != nil {
			return PlaybookRestoreReview{}, err
		}
		diff, err := parsePlaybookDiff(raw)
		if err != nil {
			return PlaybookRestoreReview{}, err
		}
		out.NeedsSources = out.NeedsSources || (reinstated.Change.OutsideDerived != nil && *reinstated.Change.OutsideDerived)
		out.Changes = append(out.Changes, ReleaseChange{Diff: diff, Author: reinstated.Author, Why: reinstated.Change.Why,
			Evidence: reinstated.Change.Evidence, Sources: reinstated.Change.Sources, OutsideDerived: reinstated.Change.OutsideDerived})
	}
	return out, ctx.Err()
}

// RecheckRestoreBase closes the gap during potentially slow history and
// routine reads before Beacon serves a passkey page. Signal checks again
// under its locks when handling the confirmed claim.
func (c *SignalPlaybook) RecheckRestoreBase(ctx context.Context, r PlaybookRestoreReview) error {
	if err := capabilityPolicy(ctx).Gate.Require("playbook_restore"); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	base, err := c.release(ctx, r.Scope, nil)
	if err != nil {
		return err
	}
	if base.Event != r.Base {
		return ErrPlaybookBaseMoved
	}
	return nil
}

// FrozenPlaybookChange is separate from general actions. Only browser review
// constructs it, from freshly checked Signal state, and holds it in memory.
type FrozenPlaybookChange struct {
	scope, kind, hash string
	metadata          Object
	sourcesRead       bool
}

func (f FrozenPlaybookChange) Scope() string     { return f.scope }
func (f FrozenPlaybookChange) Kind() string      { return f.kind }
func (f FrozenPlaybookChange) Hash() string      { return f.hash }
func (f FrozenPlaybookChange) SourcesRead() bool { return f.sourcesRead }

func (r PlaybookRestoreReview) Freeze(acknowledged bool) (FrozenPlaybookChange, error) {
	if !r.ConfirmAfter.IsZero() {
		return FrozenPlaybookChange{}, PlaybookCoolingOff{r.ConfirmAfter}
	}
	if r.NeedsSources && !acknowledged {
		return FrozenPlaybookChange{}, ErrPlaybookSources
	}
	var target any
	if r.TargetID != "" {
		target = r.TargetID
	}
	return FrozenPlaybookChange{r.Scope, playbookRestoreType, r.Hash, Object{"op": "restore", "base": r.Base, "target": target}, r.NeedsSources && acknowledged}, nil
}

type PlaybookOwnerReview struct {
	PlaybookOwnerList
	Scope, Operation, Person, Hash string
	After                          []string
	People                         map[string]PlaybookOwnerIdentity
	InactiveAfter                  bool
}

type PlaybookOwnerIdentity struct {
	ID, Name, Handle string
	Inactive         bool
}

func (r PlaybookOwnerReview) BeforePeople() []PlaybookOwnerIdentity { return r.ownerPeople(r.Owners) }
func (r PlaybookOwnerReview) AfterPeople() []PlaybookOwnerIdentity  { return r.ownerPeople(r.After) }

func (r PlaybookOwnerReview) ownerPeople(ids []string) []PlaybookOwnerIdentity {
	people := make([]PlaybookOwnerIdentity, 0, len(ids))
	for _, id := range ids {
		people = append(people, r.People[id])
	}
	return people
}

// OwnerReview resolves the union of the before and after lists once, on both
// preview and prepare. Signal requires only the resulting owners to be active.
// Labels are display data; the claim still binds IDs.
func (c *SignalPlaybook) OwnerReview(ctx context.Context, scope, op, person, expectedBase string, at time.Time, prepare bool) (PlaybookOwnerReview, error) {
	if err := capabilityPolicy(ctx).Gate.Require("playbook_owners"); err != nil {
		return PlaybookOwnerReview{}, err
	}
	state, err := c.ownerList(ctx, scope, at)
	if err != nil {
		return PlaybookOwnerReview{}, err
	}
	if prepare && !state.ConfirmAfter.IsZero() {
		return PlaybookOwnerReview{}, PlaybookCoolingOff{state.ConfirmAfter}
	}
	if prepare && state.Base != expectedBase {
		return PlaybookOwnerReview{}, ErrPlaybookBaseMoved
	}
	review := PlaybookOwnerReview{PlaybookOwnerList: state, Scope: scope}
	if prepare || op != "" || person != "" {
		review, err = state.Change(scope, op, person)
		if err != nil {
			return PlaybookOwnerReview{}, err
		}
	}
	ids := state.Owners
	if op == "add" {
		ids = review.After
	}
	review.People = make(map[string]PlaybookOwnerIdentity, len(ids))
	for _, id := range ids {
		b, err := c.read(ctx, playbookActorPath+id, 64<<10)
		var actor struct {
			PlaybookOwnerIdentity
			Type        string
			Deactivated json.RawMessage `json:"deactivated_at"`
		}
		identity := PlaybookOwnerIdentity{ID: id, Inactive: true}
		if err == nil && json.Unmarshal(b, &actor) == nil && actor.ID == id && actor.Type == "human" &&
			ValidSignalHandle(actor.Handle) && strings.TrimSpace(actor.Name) != "" && len(actor.Name) <= 1024 {
			identity = actor.PlaybookOwnerIdentity
			identity.Inactive = string(actor.Deactivated) != "null"
		}
		if identity.Inactive && slices.Contains(review.After, id) {
			if prepare {
				return PlaybookOwnerReview{}, ErrPlaybookActor
			}
			review.InactiveAfter = true
		}
		review.People[id] = identity
	}
	return review, ctx.Err()
}

func (state PlaybookOwnerList) Change(scope, op, person string) (PlaybookOwnerReview, error) {
	var review PlaybookOwnerReview
	kind := playbookOwnerType(scope)
	if kind == "" || !ValidID(person, "act") || !ValidID(state.Base, "evt") || (op != "add" && op != "remove") {
		return review, errPlaybook
	}
	after := slices.Clone(state.Owners)
	idx := slices.Index(after, person)
	switch {
	case op == "add" && idx == -1 && len(after) < 50:
		after = append(after, person)
		slices.Sort(after)
	case op == "remove" && idx != -1 && len(after) > 1:
		after = slices.Delete(after, idx, idx+1)
	case op == "remove" && idx != -1:
		return review, ErrPlaybookLastOwner
	default:
		return review, ErrPlaybookOwners
	}
	hash, err := digest(playbookOwnerStatement(scope, kind, state.Base, after))
	return PlaybookOwnerReview{PlaybookOwnerList: state, Scope: scope, Operation: op, Person: person, Hash: hash, After: after}, err
}

func playbookOwnerStatement(scope, kind, base string, ids []string) Object {
	owners := make([]any, 0, len(ids))
	for _, id := range ids {
		owners = append(owners, id)
	}
	return Object{"subject": PlaybookSubject(scope), "type": kind, "base": base, "owners": owners}
}

func (r PlaybookOwnerReview) Freeze() FrozenPlaybookChange {
	return FrozenPlaybookChange{r.Scope, playbookOwnerType(r.Scope), r.Hash,
		Object{"base": r.Base, "owners": slices.Clone(r.After)}, false}
}

type PlaybookChangeResult struct {
	Result PlaybookSendResult
	Code   string // allowlisted Signal refusal code only
}

func (c *SignalPlaybook) ConfirmChange(ctx context.Context, f FrozenPlaybookChange, credential []byte, at time.Time) PlaybookChangeResult {
	feature := "playbook_owners"
	if f.kind == playbookRestoreType {
		feature = "playbook_restore"
	}
	if capabilityPolicy(ctx).Gate.Require(feature) != nil {
		return PlaybookChangeResult{Result: PlaybookNotSent}
	}
	subject := PlaybookSubject(f.scope)
	if subject == "" || !playbookHash.MatchString(f.hash) || len(credential) == 0 || at.IsZero() {
		return PlaybookChangeResult{Result: PlaybookNotSent}
	}
	a := claimAssertion(credential, at)
	switch f.kind {
	case playbookRestoreType:
		a["restore_sha256"], a["sources_read"] = f.hash, f.sourcesRead
	case playbookOwnerType(f.scope):
		a["owners_sha256"] = f.hash
	default:
		return PlaybookChangeResult{Result: PlaybookNotSent}
	}
	m := Object{"via": "approval_app", "assertion": a}
	for key, value := range f.metadata {
		m[key] = value
	}
	b, err := json.Marshal(Object{"subject": subject, "type": f.kind, "key": "beacon:playbook:" + nonce(), "metadata": m})
	if err != nil {
		return PlaybookChangeResult{Result: PlaybookNotSent}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := c.request(ctx, http.MethodPost, playbookEventsPath, b)
	if err != nil {
		if err == errPlaybook {
			return PlaybookChangeResult{Result: PlaybookNotSent}
		}
		return PlaybookChangeResult{Result: PlaybookUnconfirmed}
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		capabilityPolicy(ctx).Observe404(feature)
	}
	switch {
	case res.StatusCode == http.StatusCreated:
		return PlaybookChangeResult{Result: PlaybookPublished}
	case res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests || res.StatusCode < 400:
		return PlaybookChangeResult{Result: PlaybookUnconfirmed}
	}
	result := PlaybookChangeResult{Result: PlaybookRefused}
	if res.StatusCode == http.StatusConflict {
		result.Result = PlaybookConflict
	}
	var problem struct{ Error struct{ Code string } }
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8193))
	if err == nil && len(raw) <= 8192 && json.Unmarshal(raw, &problem) == nil {
		switch code := problem.Error.Code; code {
		case "base_moved", "owner_cooling_off", "release_current", "owners_unchanged", "playbook_budget", "name_taken", "invalid", "forbidden", "not_found", "sources_not_read":
			result.Code = code
		}
	}
	return result
}

// ReleasedRoutine reads a routine of the current release through the pinned-routine read and
// checks it against that release's manifest: the document must be a listed item version whose
// digest covers its text. It looks in the engineering role first, then the organization. It
// returns the routine's full text; the review loop takes its limits block from it.
func (c *SignalPlaybook) ReleasedRoutine(ctx context.Context, name string) (string, error) {
	if !playbookRoutineName.MatchString(name) {
		return "", errPlaybook
	}
	var err error
	for _, scope := range []string{PlaybookEngineering, PlaybookOrg} {
		var text string
		if text, err = c.pinnedRoutine(ctx, scope, name); err == nil {
			return text, nil
		}
	}
	return "", err
}

func (c *SignalPlaybook) pinnedRoutine(ctx context.Context, scope, name string) (string, error) {
	m, err := c.release(ctx, scope, nil)
	if err != nil || m.Release <= 0 {
		return "", errPlaybook
	}
	q := url.Values{"name": {name}, "scope": {scope}, "release": {strconv.FormatInt(m.Release, 10)}}
	b, err := c.read(ctx, "/api/routine?"+q.Encode(), 256<<10)
	if err != nil {
		return "", errPlaybook
	}
	o, err := ParseObject(b)
	doc, ok := o["document"].(Object)
	if err != nil || !ok || o["scope"] != scope || o["release"] != m.Release || o["manifest_sha256"] != m.Hash ||
		doc["scope"] != scope || doc["name"] != name {
		return "", errPlaybook
	}
	delete(doc, "scope")
	ref := playbookVersionRef{text(doc, "id"), 0, text(doc, "sha256")}
	ref.Version, _ = doc["version"].(int64)
	if !slices.Contains(m.Items, ref) {
		return "", errPlaybook
	}
	binding, err := instructionVersionStatement(scope, ref.ID, ref.Version, doc)
	if err != nil {
		return "", errPlaybook
	}
	if hash, err := digest(binding); err != nil || hash != ref.SHA256 {
		return "", errPlaybook
	}
	body, ok := doc["text"].(string)
	if !ok {
		return "", errPlaybook
	}
	return body, nil
}
