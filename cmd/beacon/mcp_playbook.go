package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
	"golang.org/x/sys/unix"
)

const (
	playbookCoreBytes = 4000
	playbookCoreSlot  = 4300
	routineLimit      = 8000
	engineeringScope  = "role:engineering"
	playbookCacheName = "session-playbook.json"
	playbookCacheMax  = 2 << 20 // at most 128 bounded routines plus the session snapshot
)

var (
	routineName  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	playbookHash = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

const playbookUnavailableMessage = "Beacon could not read the released playbook from Signal and has no usable fallback."

type playbookBinding struct{ Origin, Person, Assistant string }

func (b playbookBinding) capabilities(state string) approval.SignalCapabilities {
	if b.Origin != "" && b.Person != "" {
		if dir, err := localstate.Dir(state, false); err == nil {
			if peer, err := approval.LoadSignalPeer(dir, b.Origin, b.Person); err == nil && peer != nil {
				return peer.SignalCapabilities
			}
		}
	}
	return approval.SignalCapabilities{}
}

func (b playbookBinding) valid() bool {
	_, err := approval.RecordEgress(b.Origin)
	return err == nil && approval.ValidID(b.Person, "act") && approval.ValidID(b.Assistant, "act") && b.Person != b.Assistant
}

type playbookReader struct {
	binding playbookBinding
	dir     string
	read    func(context.Context, string, map[string]any) (map[string]any, mcpFailure)
	offline bool // verification could not reach Signal, but the local binding checked out
	refused func() bool
}

type playbookManifest struct {
	Release int64  `json:"release"`
	Hash    string `json:"manifest_sha256"`
}

func (m playbookManifest) valid() bool {
	return m.Release >= 0 && m.Release <= 1<<53-1 && playbookHash.MatchString(m.Hash)
}

type playbookDocument struct {
	Name    string `json:"name"`
	Title   string `json:"title"`
	Summary string `json:"summary"`
	Scope   string `json:"scope"`
}

type playbookSnapshot struct {
	Org           playbookManifest
	Role          *playbookManifest
	Core          string
	CoreTruncated bool
	Documents     []playbookDocument
}

func (p playbookSnapshot) published() bool {
	return p.Org.Release > 0 || p.Role != nil && p.Role.Release > 0
}

func (p playbookSnapshot) manifest(scope string) playbookManifest {
	if scope == "org" {
		return p.Org
	}
	if scope == engineeringScope && p.Role != nil {
		return *p.Role
	}
	return playbookManifest{}
}

func (p playbookSnapshot) sameRelease(other playbookSnapshot) bool {
	return p.Org == other.Org && (p.Role == nil && other.Role == nil || p.Role != nil && other.Role != nil && *p.Role == *other.Role)
}

type playbookRoutine struct {
	playbookManifest
	Scope     string `json:"scope"`
	Hash      string `json:"sha256"`
	Text      string `json:"text"`
	Truncated bool   `json:"text_truncated,omitempty"`
}

type playbookCache struct {
	Binding    playbookBinding
	Generation string
	Snapshot   playbookSnapshot
	Routines   map[string]playbookRoutine
}

func projectPlaybook(obj map[string]any) (playbookSnapshot, bool) {
	var wire struct {
		playbookManifest
		Role         *playbookManifest
		Cores, Rules []struct{ Scope, Text string }
		Documents    []playbookDocument
	}
	if !playbookDecode(obj, &wire) || obj["release"] == nil || !wire.playbookManifest.valid() ||
		wire.Role != nil && !wire.Role.valid() || wire.Cores == nil || wire.Rules == nil || wire.Documents == nil || len(wire.Documents) > 128 {
		return playbookSnapshot{}, false
	}
	p := playbookSnapshot{Org: wire.playbookManifest, Role: wire.Role, Documents: wire.Documents}
	parts := make([]string, 0, len(wire.Cores)+len(wire.Rules))
	// Both cores come first, then the released rules. Signal decides whether
	// the overlay is visible. Never infer access from local roles or input.
	for _, item := range append(wire.Cores, wire.Rules...) {
		if p.manifest(item.Scope).Release == 0 || item.Text == "" {
			return playbookSnapshot{}, false
		}
		parts = append(parts, item.Text)
	}
	if !p.validDocuments() {
		return playbookSnapshot{}, false
	}
	slices.SortFunc(p.Documents, comparePlaybookDocuments)
	full := strings.Join(parts, "\n\n")
	p.Core = sessionEncodedPrefix(full, playbookCoreSlot, playbookCoreBytes)
	p.CoreTruncated = p.Core != full
	return p, true
}

func comparePlaybookDocuments(a, b playbookDocument) int { return strings.Compare(a.Name, b.Name) }

func (p playbookSnapshot) validDocuments() bool {
	if len(p.Documents) > 128 {
		return false
	}
	seen := make(map[string]bool, len(p.Documents))
	for _, d := range p.Documents {
		if !routineName.MatchString(d.Name) || seen[d.Name] || p.manifest(d.Scope).Release == 0 {
			return false
		}
		seen[d.Name] = true
	}
	return true
}

func (c playbookCache) valid() bool {
	p := c.Snapshot
	if !p.Org.valid() || p.Role != nil && !p.Role.valid() || !p.validDocuments() || !slices.IsSortedFunc(p.Documents, comparePlaybookDocuments) ||
		len(p.Core) > playbookCoreBytes || sessionSize(p.Core) > playbookCoreSlot || len(c.Routines) > 128 {
		return false
	}
	for name, doc := range c.Routines {
		if !routineName.MatchString(name) || doc.Release < 1 || p.manifest(doc.Scope) != doc.playbookManifest ||
			!playbookHash.MatchString(doc.Hash) || len(doc.Text) > routineLimit || sessionSize(doc.Text) > routineLimit-512 {
			return false
		}
	}
	return true
}

func playbookDecode(obj map[string]any, dst any) bool {
	if obj == nil {
		return false
	}
	b, err := json.Marshal(obj)
	return err == nil && json.Unmarshal(b, dst) == nil
}

func playbookProvenance(m playbookManifest, served []byte, offline bool) approval.Object {
	source := "signal"
	if offline {
		source = "cache"
	}
	return approval.Object{"release": m.Release, "manifest_sha256": m.Hash, "served_sha256": fmt.Sprintf("sha256:%x", sha256.Sum256(served)), "source": source, "stale": offline}
}

func (p playbookSnapshot) result(offline bool) approval.Object {
	// Reserve the larger live provenance when clipping the index: the exact
	// same content (and served hash) must fit when replayed from cache.
	out := playbookProvenance(p.Org, nil, false)
	if p.Role != nil {
		out["role"] = p.Role
	}
	if !p.published() {
		delete(out, "served_sha256")
		out["status"] = "not_published"
		out["message"] = "No playbook published yet."
		return out
	}
	out["core"] = p.Core
	if p.CoreTruncated {
		out["core_truncated"] = true
	}
	index := make([]approval.Object, 0, len(p.Documents))
	for _, doc := range p.Documents {
		if doc.Name == "core" {
			continue
		}
		index = append(index, approval.Object{"name": doc.Name, "title": doc.Title, "summary": doc.Summary, "scope": doc.Scope})
	}
	delegation := p.readBeforeDelegating()
	if delegation != nil {
		// Reserve the marker so that leaving the list out can always be reported.
		out[delegationMarker] = true
	}
	sessionPutList(out, "routines", index, sessionPlaybookBudget, false)
	if delegation != nil {
		delete(out, delegationMarker)
		out["read_before_delegating"] = delegation
		if sessionSize(out) > sessionPlaybookBudget {
			delete(out, "read_before_delegating")
			out[delegationMarker] = true
		}
	}
	served, _ := json.Marshal(approval.Object{"core": out["core"], "routines": out["routines"]})
	out["served_sha256"] = fmt.Sprintf("sha256:%x", sha256.Sum256(served))
	if offline {
		out["source"], out["stale"] = "cache", true
	}
	return out
}

const delegationMarker = "read_before_delegating_truncated"

// delegationRoutines are read before delegating in an engineering session, in this order.
var delegationRoutines = []string{"delegate", "builder-limits", "review", "merge"}

// readBeforeDelegating names the delegation routines in a release that includes the engineering
// role, or is empty if it has none of them; nil without that role. Names come from the validated
// release documents, not the clipped index, and carry no text.
func (p playbookSnapshot) readBeforeDelegating() []string {
	if p.Role == nil || p.Role.Release == 0 {
		return nil
	}
	names := []string{}
	for _, name := range delegationRoutines {
		if slices.ContainsFunc(p.Documents, func(d playbookDocument) bool { return d.Name == name }) {
			names = append(names, name)
		}
	}
	return names
}

func playbookUnavailable() approval.Object {
	return approval.Object{"status": "playbook_unavailable", "message": playbookUnavailableMessage}
}

func (r playbookReader) denied(ctx context.Context) bool {
	return ctx.Err() == context.Canceled || r.refused != nil && r.refused()
}

func (r playbookReader) current(ctx context.Context) (playbookSnapshot, mcpFailure) {
	if r.read != nil {
		obj, failure := r.read(ctx, "get_playbook", map[string]any{})
		if failure.reason != "" {
			return playbookSnapshot{}, failure
		}
		if p, ok := projectPlaybook(obj); ok {
			return p, mcpFailure{}
		}
	}
	if r.offline {
		return playbookSnapshot{}, mcpFailure{reason: mcpUnreachable}
	}
	return playbookSnapshot{}, mcpFailure{reason: mcpResponseError}
}

func sessionPlaybook(ctx context.Context, r playbookReader) approval.Object {
	// Session release reads are distinct from the personal digest below them.
	if missing := r.binding.capabilities(r.dir).MissingFor("session_playbook"); missing != "" {
		return capabilityUnavailable(missing)
	}
	generation, cacheable := r.cacheGeneration()
	p, failure := r.current(ctx)
	if r.denied(ctx) {
		return playbookUnavailable()
	}
	if failure.capability != "" {
		return capabilityUnavailable(failure.capability)
	}
	if failure.reason == "" {
		if cacheable {
			r.save(generation, p, "", playbookRoutine{})
		}
		return p.result(false)
	}
	if failure.reason == mcpUnreachable {
		if cache := r.load(); cache.Snapshot.published() && !r.denied(ctx) {
			return cache.Snapshot.result(true)
		}
	}
	return playbookUnavailable()
}

func sessionRoutine(ctx context.Context, r playbookReader, name string) approval.Object {
	if missing := r.binding.capabilities(r.dir).MissingFor("get_routine"); missing != "" {
		return capabilityUnavailable(missing)
	}
	generation, cacheable := r.cacheGeneration()
	p, failure := r.current(ctx)
	if !r.denied(ctx) && failure.reason == "" {
		// Pin both scopes to the current manifest read, not to a local guess.
		// This also makes a successful routine safe to reuse with that snapshot.
		args := map[string]any{"name": name, "release": p.Org.Release}
		if p.Role != nil {
			args["role_release"] = p.Role.Release
		}
		obj, problem := r.read(ctx, "get_routine", args)
		if !r.denied(ctx) && problem.capability != "" {
			return capabilityUnavailable(problem.capability)
		}
		if !r.denied(ctx) && problem.reason == "" {
			var wire struct {
				playbookManifest
				Scope    string
				Document struct{ Name, Scope, Text, SHA256 string }
			}
			if playbookDecode(obj, &wire) && wire.Document.Name == name && wire.Document.Scope == wire.Scope &&
				wire.Release > 0 && p.manifest(wire.Scope) == wire.playbookManifest && playbookHash.MatchString(wire.Document.SHA256) {
				doc := playbookRoutine{playbookManifest: wire.playbookManifest, Scope: wire.Scope, Hash: wire.Document.SHA256}
				doc.Text = sessionEncodedPrefix(wire.Document.Text, routineLimit-512, routineLimit)
				doc.Truncated = doc.Text != wire.Document.Text
				if cacheable {
					r.save(generation, p, name, doc)
				}
				return doc.result(name, false)
			}
		}
		if !r.denied(ctx) && problem.status == http.StatusNotFound {
			if cacheable {
				r.save(generation, p, "", playbookRoutine{})
			}
			return routineUnavailable("No released routine has that name.")
		}
		if !r.denied(ctx) && problem.reason == mcpUnreachable {
			if cache := r.load(); p.sameRelease(cache.Snapshot) && !r.denied(ctx) {
				return cache.routine(name)
			}
		}
	} else if !r.denied(ctx) && failure.capability != "" {
		return capabilityUnavailable(failure.capability)
	} else if !r.denied(ctx) && failure.reason == mcpUnreachable {
		if cache := r.load(); !r.denied(ctx) {
			return cache.routine(name)
		}
	}
	return rulesToolError("playbook_unavailable", playbookUnavailableMessage)
}

func routineUnavailable(message string) approval.Object {
	return rulesToolError("routine_unavailable", message)
}

func (doc playbookRoutine) result(name string, offline bool) approval.Object {
	out := playbookProvenance(doc.playbookManifest, []byte(doc.Text), offline)
	out["name"], out["scope"], out["sha256"], out["text"] = name, doc.Scope, doc.Hash, doc.Text
	if doc.Truncated {
		out["text_truncated"] = true
	}
	return out
}

func (c playbookCache) routine(name string) approval.Object {
	if doc, ok := c.Routines[name]; ok && doc.Release > 0 && c.Snapshot.manifest(doc.Scope) == doc.playbookManifest {
		return doc.result(name, true)
	}
	if !c.Snapshot.published() {
		return rulesToolError("playbook_unavailable", "No cached playbook is available.")
	}
	return routineUnavailable("This routine is not cached for the last served release.")
}

func (r playbookReader) readCache() playbookCache {
	f, err := approval.OpenPrivate(filepath.Join(r.dir, playbookCacheName), os.O_RDONLY)
	if err != nil {
		return playbookCache{}
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, playbookCacheMax+1))
	var c playbookCache
	if err != nil || len(b) > playbookCacheMax || !utf8.Valid(b) || json.Unmarshal(b, &c) != nil || c.Binding != r.binding {
		return playbookCache{}
	}
	return c
}

func (r playbookReader) cacheLock(mode int) *os.File {
	if r.dir == "" || !r.binding.valid() {
		return nil
	}
	flags := os.O_RDONLY
	if mode&unix.LOCK_EX != 0 {
		flags = os.O_CREATE | os.O_RDWR
	}
	lock, err := approval.OpenPrivate(filepath.Join(r.dir, playbookCacheName+".lock"), flags)
	if err != nil {
		return nil
	}
	for {
		err = unix.Flock(int(lock.Fd()), mode)
		if err == nil {
			return lock
		}
		if err != unix.EINTR {
			lock.Close()
			return nil
		}
	}
}

func (r playbookReader) generationPath() string {
	b, _ := json.Marshal(r.binding)
	return filepath.Join(r.dir, fmt.Sprintf("%s.revoked-%x", playbookCacheName, sha256.Sum256(b)))
}

// A per-pairing marker prevents reads already in flight in another MCP process
// from restoring the deleted snapshot. A later live read can populate a new one.
// An absent marker is the initial generation, including for pre-upgrade caches.
func (r playbookReader) cacheGeneration() (string, bool) {
	if r.dir == "" || !r.binding.valid() {
		return "", false
	}
	f, err := approval.OpenPrivate(r.generationPath(), os.O_RDONLY)
	if os.IsNotExist(err) {
		return "", true
	}
	if err != nil {
		return "", false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 65))
	return string(b), err == nil && len(b) >= 26 && len(b) <= 64
}

func (r playbookReader) load() playbookCache {
	lock := r.cacheLock(unix.LOCK_SH | unix.LOCK_NB)
	if lock == nil {
		return playbookCache{}
	}
	defer lock.Close()
	c := r.readCache()
	if generation, ok := r.cacheGeneration(); !ok || c.Generation != generation || !c.valid() {
		return playbookCache{}
	}
	return c
}

func (r playbookReader) evict() {
	lock := r.cacheLock(unix.LOCK_EX)
	if lock == nil {
		return
	}
	defer lock.Close()
	_ = approval.WritePrivate(r.generationPath(), []byte(rand.Text()))
	if r.readCache().Binding == r.binding && os.Remove(filepath.Join(r.dir, playbookCacheName)) == nil {
		_ = approval.FlushDirectory(r.dir)
	}
}

func (r playbookReader) save(generation string, p playbookSnapshot, name string, doc playbookRoutine) {
	// Serialize read/merge/replace with revocation across MCP processes. A busy
	// writer must not delay normal sessions.
	lock := r.cacheLock(unix.LOCK_EX | unix.LOCK_NB)
	if lock == nil {
		return
	}
	defer lock.Close()
	if current, ok := r.cacheGeneration(); !ok || generation != current || r.refused != nil && r.refused() {
		return
	}
	c := r.readCache()
	if c.Generation != generation || !c.valid() || !p.sameRelease(c.Snapshot) || c.Routines == nil {
		c.Routines = make(map[string]playbookRoutine)
	}
	c.Binding, c.Generation, c.Snapshot = r.binding, generation, p
	if name != "" {
		c.Routines[name] = doc
	}
	b, err := json.Marshal(c)
	if err == nil && len(b) <= playbookCacheMax {
		_ = approval.WritePrivate(filepath.Join(r.dir, playbookCacheName), b)
	}
}
