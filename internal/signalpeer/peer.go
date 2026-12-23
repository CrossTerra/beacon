package signalpeer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/contracts"
	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/statefile"
)

const (
	SignalCapabilitiesPath    = "/api/capabilities"
	SignalCapabilityMissing   = "signal_capability_missing"
	ContractsFormatMismatch   = "contracts_format_mismatch"
	SignalCapabilitiesUnknown = "unknown"
	SignalCapabilitiesInvalid = "invalid"
	SignalCapabilitiesKnown   = "known"
	signalPeerFile            = "signal-peer.json"
	maxPeerHistory            = 20
	deferredMergeRecordFormat = 2
	reviewLoopRecordFormat    = 3
)

var (
	ErrCapabilitiesInvalid     = errors.New("unverified Signal capabilities reply")
	ErrCapabilitiesUnavailable = errors.New("capability discovery is unavailable")
	capabilityName             = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)
	serverVersion              = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	serverCommit               = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
	beaconCommit               = regexp.MustCompile(`^[0-9a-f]{7,40}(\+modified)?$`)
	peerVocabulary             = contracts.Capabilities()
	peerAnyOf                  = contracts.AnyOfFeatures()
	peerFormat                 = contracts.Format()
	// retiredCapabilities stay in the format-2 and format-3 vocabularies only because names are
	// append-only within a format. No Beacon feature needs them (DEC-87), so a
	// server that omits one has no gap.
	retiredCapabilities = []string{"attention.read"}
	// unusedCapabilities are published so that Signal can advertise them before any
	// Beacon feature uses them, so a server that omits one has no gap either.
	unusedCapabilities = []string{"attention.get", "attention.owed", "story.get"}
	// unwiredCapabilities gate a feature Signal does not accept yet, so a server that
	// omits one has no gap, but the feature still needs it: loop records stay local
	// without it. records.review_loop is removed from this list in the change that
	// follows Signal accepting review loop records.
	unwiredCapabilities = []string{"records.review_loop"}
	ungatedCapabilities = slices.Concat(retiredCapabilities, unusedCapabilities)
	gaplessCapabilities = slices.Concat(ungatedCapabilities, unwiredCapabilities)
)

type ServerBuild struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
}

type PeerContracts struct {
	Formats []int `json:"formats"`
	Beacon  struct {
		Commit string `json:"commit"`
		Tag    string `json:"tag,omitempty"`
	} `json:"beacon"`
}

type SignalCapabilities struct {
	Status    string         `json:"status"`
	Signal    *ServerBuild   `json:"signal,omitempty"`
	Contracts *PeerContracts `json:"contracts,omitempty"`
	Names     []string       `json:"capabilities"`
}

type CapabilityGap struct {
	Name     string   `json:"capability"`
	Features []string `json:"features"`
}

func (c SignalCapabilities) Has(name string) bool { return slices.Contains(c.Names, name) }

func (c SignalCapabilities) Unknown() bool {
	return c.Status != SignalCapabilitiesKnown
}

func (c SignalCapabilities) Compatible() bool {
	return c.Contracts.supportsFormat(1, peerFormat)
}

func (p *PeerContracts) supportsFormat(first, current int) bool {
	return p != nil && slices.ContainsFunc(p.Formats, func(n int) bool {
		return first <= n && n <= current
	})
}

func (c SignalCapabilities) supportsCapability(name string) bool {
	if !c.Has(name) {
		return false
	}
	switch name {
	case "records.merge_when_ready":
		return c.Contracts.supportsFormat(deferredMergeRecordFormat, peerFormat)
	case "records.review_loop":
		return c.Contracts.supportsFormat(reviewLoopRecordFormat, peerFormat)
	}
	return c.Compatible()
}

func (c SignalCapabilities) Missing() []CapabilityGap {
	var gaps []CapabilityGap
	if !c.Unknown() {
		for _, cap := range peerVocabulary {
			if !c.supportsCapability(cap.Name) && !slices.Contains(gaplessCapabilities, cap.Name) {
				features := slices.DeleteFunc(slices.Clone(cap.Features), func(feature string) bool {
					return slices.Contains(peerAnyOf, feature) && c.MissingFor(feature) == ""
				})
				gaps = append(gaps, CapabilityGap{cap.Name, features})
			}
		}
	}
	return gaps
}

func (c SignalCapabilities) MissingFor(feature string) string {
	if c.Unknown() {
		return ""
	}
	anyOf := slices.Contains(peerAnyOf, feature)
	var missing string
	for _, cap := range peerVocabulary {
		if !slices.Contains(cap.Features, feature) || slices.Contains(ungatedCapabilities, cap.Name) {
			continue
		}
		if c.supportsCapability(cap.Name) {
			if anyOf {
				return ""
			}
		} else if !anyOf {
			return cap.Name
		} else if missing == "" {
			missing = cap.Name
		}
	}
	return missing
}

func (c SignalCapabilities) PairingMissing(keepCollector bool) string {
	if !c.Unknown() {
		// Lead with the versioned exchange, even if the server claims nothing.
		if !c.Has("pairing.v2") {
			return "pairing.v2"
		}
		for _, cap := range peerVocabulary {
			if cap.RequiredForPairing && !c.Has(cap.Name) && !(keepCollector && cap.Name == "collector.relay_grant") {
				return cap.Name
			}
		}
	}
	return ""
}

type MissingCapability string

func (e MissingCapability) Error() string { return SignalCapabilityMissing + ": " + string(e) }

// CapabilityGate is a live availability check. Nil preserves pre-discovery behavior.
type CapabilityGate func() SignalCapabilities

func (g CapabilityGate) Require(feature string) error {
	if g != nil {
		if name := g().MissingFor(feature); name != "" {
			return MissingCapability(name)
		}
	}
	return nil
}

// CapabilityWatch records unexpected route failures and asks the service to recheck.
type CapabilityWatch func(feature string)

type CapabilityPolicy struct {
	Gate     CapabilityGate
	NotFound CapabilityWatch
}

type capabilityPolicyKey struct{}

func (p CapabilityPolicy) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, capabilityPolicyKey{}, p)
}

// PolicyFrom returns the capability policy ctx carries, or the zero policy.
func PolicyFrom(ctx context.Context) CapabilityPolicy {
	p, _ := ctx.Value(capabilityPolicyKey{}).(CapabilityPolicy)
	return p
}

func (p CapabilityPolicy) Observe404(feature string) {
	if p.NotFound != nil && p.Gate != nil && !p.Gate().Unknown() && p.Gate.Require(feature) == nil {
		p.NotFound(feature)
	}
}

func (c SignalCapabilities) AdvertisedFor(feature string) []string {
	var names []string
	for _, cap := range peerVocabulary {
		if c.Has(cap.Name) && slices.Contains(cap.Features, feature) {
			names = append(names, cap.Name)
		}
	}
	return names
}

// OriginHost checks a Signal origin and returns its host, with no routes. HTTP is accepted only on a literal
// loopback IP for fakes.
func OriginHost(origin string) (egress.Host, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || (origin != u.Scheme+"://"+u.Host) || u.User != nil || strings.HasSuffix(u.Host, ":") ||
		(u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) {
		return egress.Host{}, errors.New("invalid Signal origin")
	}
	return egress.Host{Address: egress.Address(u)}, nil
}

// SingleRequestClient sends one request per connection to host and never follows a redirect.
func SingleRequestClient(host egress.Host) *http.Client {
	return &http.Client{
		Transport:     egress.SingleRequestTransport([]string{host.Address}),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ValidHandle checks a Signal handle without its leading @.
func ValidHandle(handle string) bool { return actorHandle.MatchString(handle) }

var actorHandle = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func CapabilitiesEgress(origin string) (egress.Host, error) {
	h, err := OriginHost(origin)
	return h.WithRoutes("Signal server capability discovery", []string{"GET " + SignalCapabilitiesPath}), err
}

// ReadSignalCapabilities sends a bodyless read to exactly one, already pinned origin.
// An absent route selects legacy behavior; failures don't establish a list.
func ReadSignalCapabilities(ctx context.Context, origin string, role buildinfo.Role, authorize func(http.Header), transport func([]string) http.RoundTripper) (SignalCapabilities, error) {
	unknown := SignalCapabilities{Status: SignalCapabilitiesUnknown}
	invalid := SignalCapabilities{Status: SignalCapabilitiesInvalid}
	h, err := CapabilitiesEgress(origin)
	if err != nil || authorize == nil {
		return invalid, ErrCapabilitiesInvalid
	}
	client := SingleRequestClient(h)
	if transport != nil {
		allowed := []string{h.Address}
		client.Transport = egress.Guard(allowed, transport(allowed))
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+SignalCapabilitiesPath, nil)
	if err != nil {
		return invalid, ErrCapabilitiesInvalid
	}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("User-Agent", buildinfo.UserAgent(role))
	authorize(r.Header)
	res, err := client.Do(r)
	if err != nil {
		return unknown, ErrCapabilitiesUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return unknown, nil
	}
	if res.StatusCode != http.StatusOK {
		if res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500 {
			return unknown, fmt.Errorf("%w (HTTP %d)", ErrCapabilitiesUnavailable, res.StatusCode)
		}
		return invalid, fmt.Errorf("%w (HTTP %d)", ErrCapabilitiesInvalid, res.StatusCode)
	}
	const limit = 8 << 10
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return unknown, ErrCapabilitiesUnavailable
	}
	if len(b) > limit {
		return invalid, ErrCapabilitiesInvalid
	}
	return ParseCapabilities(b)
}

// ParseCapabilities parses a capabilities reply body.
func ParseCapabilities(b []byte) (SignalCapabilities, error) {
	bad := SignalCapabilities{Status: SignalCapabilitiesInvalid}
	o, err := statefile.ParseObject(b)
	if err != nil {
		return bad, ErrCapabilitiesInvalid
	}
	sig, _ := o["signal"].(statefile.Object)
	con, _ := o["contracts"].(statefile.Object)
	pin, _ := con["beacon"].(statefile.Object)
	version, _ := sig["version"].(string)
	commit, hasCommit := sig["commit"]
	sha, _ := commit.(string)
	pinSHA, _ := pin["commit"].(string)
	tag, hasTag := pin["tag"]
	tagText, _ := tag.(string)
	formats, formatsOK := con["formats"].([]any)
	names, namesOK := o["capabilities"].([]any)
	if !hasCommit || commit != nil && !serverCommit.MatchString(sha) || !validVersion(version) || !serverCommit.MatchString(pinSHA) ||
		hasTag && tag != nil && !validVersion(tagText) || !formatsOK || len(formats) == 0 || len(formats) > 16 || !namesOK || len(names) > 64 {
		return bad, ErrCapabilitiesInvalid
	}
	c := SignalCapabilities{Status: SignalCapabilitiesKnown, Signal: &ServerBuild{version, sha}, Contracts: &PeerContracts{}, Names: []string{}}
	c.Contracts.Beacon.Commit, c.Contracts.Beacon.Tag = pinSHA, tagText
	for _, field := range formats {
		n, ok := field.(int64)
		if !ok || n < 1 || n > 999 || slices.Contains(c.Contracts.Formats, int(n)) {
			return bad, ErrCapabilitiesInvalid
		}
		c.Contracts.Formats = append(c.Contracts.Formats, int(n))
	}
	seen := make(map[string]bool)
	for _, field := range names {
		name, ok := field.(string)
		if !ok || !capabilityName.MatchString(name) || seen[name] {
			return bad, ErrCapabilitiesInvalid
		}
		seen[name] = true
		if slices.ContainsFunc(peerVocabulary, func(c contracts.Capability) bool { return c.Name == name }) {
			c.Names = append(c.Names, name)
		}
	}
	slices.Sort(c.Names)
	slices.Sort(c.Contracts.Formats)
	return c, nil
}

func validVersion(s string) bool { return len(s) <= 64 && serverVersion.MatchString(s) }

type BeaconBuild struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Format  int    `json:"format"`
}

func NewBeaconBuild(version, commit string) BeaconBuild {
	if version != "dev" && !validVersion(version) {
		version = ""
	}
	if !beaconCommit.MatchString(commit) {
		commit = ""
	}
	return BeaconBuild{version, commit, peerFormat}
}

type SignalPeerEntry struct {
	CheckedAt time.Time   `json:"checked_at"`
	Beacon    BeaconBuild `json:"beacon"`
	SignalCapabilities
	Missing          []CapabilityGap        `json:"missing,omitempty"`
	AdvertisedFailed []string               `json:"advertised_failed,omitempty"`
	CheckProblem     SignalPeerCheckProblem `json:"check_problem,omitempty"`
}

type SignalPeerCheckProblem string

const (
	SignalPeerCheckUnavailable SignalPeerCheckProblem = "capabilities_unavailable"
	SignalPeerCheckInvalid     SignalPeerCheckProblem = "capabilities_invalid"
)

type SignalPeer struct {
	Origin string `json:"origin"`
	Person string `json:"person_id"`
	SignalPeerEntry
	Previous []SignalPeerEntry `json:"previous,omitempty"`
}

// LoadSignalPeer reports only a record for the locally selected origin and person.
func LoadSignalPeer(dir, origin, person string) (*SignalPeer, error) {
	f, err := statefile.OpenPrivate(filepath.Join(dir, signalPeerFile), os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const limit = 256 << 10
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	var p SignalPeer
	if err != nil || len(b) > limit || json.Unmarshal(b, &p) != nil || len(p.Previous) >= maxPeerHistory {
		return nil, ErrCapabilitiesInvalid
	}
	if p.Origin != origin || p.Person != person {
		return nil, nil
	}
	for _, e := range append([]*SignalPeerEntry{&p.SignalPeerEntry}, peerHistoryEntries(p.Previous)...) {
		// Older records inferred missing capabilities from an invalid reply.
		if e.Status == SignalCapabilitiesInvalid {
			e.Status, e.CheckProblem = SignalCapabilitiesUnknown, SignalPeerCheckInvalid
		}
		if !e.valid() {
			return nil, ErrCapabilitiesInvalid
		}
		// Feature labels can change without a format bump. Derive gaps from the
		// validated observation, not from the saved diagnostic projection.
		e.Missing = e.SignalCapabilities.Missing()
	}
	return &p, nil
}

func peerHistoryEntries(entries []SignalPeerEntry) []*SignalPeerEntry {
	out := make([]*SignalPeerEntry, len(entries))
	for i := range entries {
		out[i] = &entries[i]
	}
	return out
}

// recordedCapabilities is an availability hint for the other Beacon commands
// sharing the instance's state. It is never used to verify a credential.
func recordedCapabilities(dir, origin, person string) SignalCapabilities {
	if p, err := LoadSignalPeer(dir, origin, person); err == nil && p != nil {
		return p.SignalCapabilities
	}
	return SignalCapabilities{}
}

// CachedRecordedCapabilities avoids decoding the history for every collector
// call. The service publishes by atomic rename, so a withdrawal is visible on
// the next call without freezing the list for the life of a long-running run.
func CachedRecordedCapabilities(dir, origin, person string) CapabilityGate {
	var mu sync.Mutex
	var last os.FileInfo
	var caps SignalCapabilities
	return func() SignalCapabilities {
		mu.Lock()
		defer mu.Unlock()
		info, err := statefile.CheckPrivate(filepath.Join(dir, signalPeerFile), 0o600)
		if err != nil {
			last, caps = nil, SignalCapabilities{}
		} else if last == nil || !os.SameFile(last, info) || last.ModTime() != info.ModTime() || last.Size() != info.Size() {
			last, caps = info, recordedCapabilities(dir, origin, person)
		}
		return caps
	}
}

func (e SignalPeerEntry) valid() bool {
	if e.CheckProblem != "" && e.CheckProblem != SignalPeerCheckUnavailable && e.CheckProblem != SignalPeerCheckInvalid {
		return false
	}
	if e.CheckedAt.IsZero() || e.Beacon.Format < 1 || e.Beacon.Format > 999 ||
		(e.Beacon.Version != "" && e.Beacon.Version != "dev" && !validVersion(e.Beacon.Version)) ||
		(e.Beacon.Commit != "" && !beaconCommit.MatchString(e.Beacon.Commit)) {
		return false
	}
	if e.Status == SignalCapabilitiesKnown {
		if e.Signal == nil || e.Contracts == nil || e.Names == nil || !validVersion(e.Signal.Version) ||
			e.Signal.Commit != "" && !serverCommit.MatchString(e.Signal.Commit) || !serverCommit.MatchString(e.Contracts.Beacon.Commit) ||
			e.Contracts.Beacon.Tag != "" && !validVersion(e.Contracts.Beacon.Tag) || len(e.Contracts.Formats) < 1 || len(e.Contracts.Formats) > 16 {
			return false
		}
		for _, n := range e.Contracts.Formats {
			if n < 1 || n > 999 {
				return false
			}
		}
		if !slices.IsSorted(e.Names) || len(slices.Compact(slices.Clone(e.Names))) != len(e.Names) {
			return false
		}
		for _, name := range e.Names {
			if !slices.ContainsFunc(peerVocabulary, func(c contracts.Capability) bool { return c.Name == name }) {
				return false
			}
		}
	} else if (e.Status != SignalCapabilitiesInvalid && e.Status != SignalCapabilitiesUnknown) || e.Signal != nil || e.Contracts != nil || e.Names != nil {
		return false
	}
	for _, name := range e.AdvertisedFailed {
		if !e.Has(name) {
			return false
		}
	}
	return true
}

// SaveSignalPeer is called by the instance-lock owner only. Time updates on every
// check; history records transitions, not periodic repetitions of the same state.
func SaveSignalPeer(dir, origin, person string, next SignalPeerEntry) error {
	if _, err := OriginHost(origin); err != nil || (!statefile.ValidID(person, "act") && !(len(person) > 1 && person[0] == '@' && ValidHandle(person[1:]))) {
		return ErrCapabilitiesInvalid
	}
	next.Missing = next.SignalCapabilities.Missing()
	if !next.valid() {
		return ErrCapabilitiesInvalid
	}
	p, err := LoadSignalPeer(dir, origin, person)
	if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, ErrCapabilitiesInvalid) {
		return err
	}
	if p == nil {
		p = &SignalPeer{Origin: origin, Person: person}
	}
	if old := p.SignalPeerEntry; !old.CheckedAt.IsZero() {
		compare := old
		compare.CheckedAt = next.CheckedAt
		if !reflect.DeepEqual(compare, next) {
			p.Previous = append([]SignalPeerEntry{old}, p.Previous...)
			p.Previous = p.Previous[:min(len(p.Previous), maxPeerHistory-1)]
		}
	}
	p.SignalPeerEntry = next
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return statefile.WritePrivate(filepath.Join(dir, signalPeerFile), append(b, '\n'))
}
