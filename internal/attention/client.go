// Package attention reads "What needs me?" for a host's pinned Signal person and work threads.
// It is not a tool, and the binding and credential must never come from model arguments.
package attention

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/source"
)

var (
	ErrBinding     = errors.New("could not confirm the Signal attention binding")
	ErrCredential  = errors.New("a dedicated Signal reader key is required")
	ErrUnavailable = errors.New("could not read Signal attention")
	ErrMalformed   = errors.New("invalid Signal attention response")
	ErrIncomplete  = errors.New("incomplete Signal attention response")
	ErrStale       = errors.New("stale or inconsistent Signal attention response")
)

// Binding is supplied by the trusted host independently of the credential. New copies Threads.
type Binding struct {
	Origin      string
	ReaderID    string
	HumanID     string
	HumanHandle string // without @; the collector uses it in its coverage selectors
	CollectorID string // the integration this host trusts to report coverage for the person
	Threads     []WorkThread
}

// WorkThread pins one outside subject to its thread. Label is locally chosen display text, not a Signal title.
// Source is the configured Beacon source name that the host knows covers this subject, not the subject's prefix.
type WorkThread struct {
	ID      string
	Number  int64
	Subject string
	Label   string
	Source  string
}

// Snapshot is complete only when both the Signal read and upstream coverage are verified for the selection.
// SignalComplete with !Complete means the items are partial. A failed Read always returns the zero Snapshot.
type Snapshot struct {
	Complete       bool             `json:"complete"`
	SignalComplete bool             `json:"signal_complete"`
	ReadAt         time.Time        `json:"read_at,omitzero"`
	Items          []Item           `json:"items,omitempty"`
	Coverage       []SourceCoverage `json:"coverage,omitempty"`
}

type Item struct {
	Label    string     `json:"label"`
	ThreadID string     `json:"thread_id"`
	Number   int64      `json:"thread_number"`
	Evidence []Evidence `json:"evidence"`
}

// Evidence contains a fixed kind, a Signal event reference, and its timestamp. At is the triage's
// set_at for QueueEvidence or the asking event's occurred_at for AskEvidence.
type Evidence struct {
	Kind    string    `json:"kind"`
	EventID string    `json:"event_id"`
	At      time.Time `json:"at"`
}

const (
	QueueEvidence = "queue"
	AskEvidence   = "open_ask"
	pageLimit     = 100
)

type Client struct {
	binding Binding
	http    *http.Client
	sources []string
}

// Egress declares the sole destination used by the reader. A host enabling the reader must list it
// in its egress report. There is no Beacon CLI or service caller for this package.
func Egress(origin string) (egress.Host, error) {
	host, err := approval.RecordEgress(origin)
	if err != nil || !strings.HasPrefix(origin, "https://") {
		return egress.Host{}, ErrBinding
	}
	host.Purpose = "Signal attention: reader identity, selected work and collector coverage"
	return host, nil
}

func New(b Binding) (*Client, error) { return newClient(b, nil) }

// Only package tests can replace the transport, under the same egress guard.
func newClient(b Binding, transport http.RoundTripper) (*Client, error) {
	host, err := Egress(b.Origin)
	if err != nil || !approval.ValidID(b.ReaderID, "act") || !approval.ValidID(b.HumanID, "act") || b.ReaderID == b.HumanID ||
		!approval.ValidSignalHandle(b.HumanHandle) || !approval.ValidID(b.CollectorID, "act") ||
		b.CollectorID == b.HumanID || b.CollectorID == b.ReaderID ||
		len(b.Threads) == 0 || len(b.Threads) > pageLimit {
		return nil, ErrBinding
	}
	ids, numbers, subjects := map[string]bool{}, map[int64]bool{}, map[string]bool{}
	sources := map[string]bool{}
	for _, pin := range b.Threads {
		if !approval.ValidID(pin.ID, "thr") || pin.Number <= 0 || pin.Number > (1<<53)-1 ||
			!validSubject(pin.Subject) || strings.TrimSpace(pin.Subject) != pin.Subject || strings.HasPrefix(pin.Subject, "signal:") ||
			strings.TrimSpace(pin.Label) == "" || len(pin.Source) > 64 || !source.ValidName(pin.Source) ||
			ids[pin.ID] || numbers[pin.Number] || subjects[pin.Subject] {
			return nil, ErrBinding
		}
		ids[pin.ID], numbers[pin.Number], subjects[pin.Subject] = true, true, true
		sources[pin.Source] = true
	}
	b.Threads = slices.Clone(b.Threads)
	allowed := []string{host.Address}
	if transport == nil {
		transport = egress.Transport(allowed)
	} else {
		transport = egress.Guard(allowed, transport)
	}
	return &Client{binding: b, sources: slices.Sorted(maps.Keys(sources)), http: &http.Client{
		Transport:     transport,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Read uses only key, without storing it or accessing any vault. Identity and scope checks are fresh
// on every call. It never follows a cursor. Incomplete coverage can only downgrade a verified Signal
// read, never salvage failed work or an unverified reader.
func (c *Client) Read(ctx context.Context, key keychain.Secret) (Snapshot, error) {
	if c == nil || c.http == nil {
		return Snapshot{}, ErrBinding
	}
	if !keychain.SignalAPIKey(key) {
		return Snapshot{}, ErrCredential
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := c.verify(ctx, key); err != nil {
		return Snapshot{}, fmt.Errorf("verify reader: %w", err)
	}
	threads, err := c.readThreads(ctx, key)
	if err != nil {
		return Snapshot{}, fmt.Errorf("verify work threads: %w", err)
	}
	evidence := make(map[string]locatedEvidence)
	queued, err := c.readQueue(ctx, key, threads, started, evidence)
	if err != nil {
		return Snapshot{}, fmt.Errorf("read attention queue: %w", err)
	}
	if err := c.searchAsks(ctx, key, threads, queued, evidence); err != nil {
		return Snapshot{}, fmt.Errorf("read open asks: %w", err)
	}
	// A hidden, moved or archived thread can silently disappear from both lists. Check the pins
	// again even on empty results; this is a consistency check, not a transactional snapshot.
	after, err := c.readThreads(ctx, key)
	if err != nil {
		return Snapshot{}, fmt.Errorf("recheck work threads: %w", err)
	}
	if !maps.Equal(threads, after) {
		return Snapshot{}, ErrStale
	}
	if ctx.Err() != nil {
		return Snapshot{}, ErrUnavailable
	}
	checks, err := c.checkCoverage(ctx, key)
	if err != nil {
		return Snapshot{}, fmt.Errorf("verify reader: %w", err)
	}
	result := Snapshot{Complete: true, SignalComplete: true, ReadAt: time.Now().UTC(), Items: c.items(evidence)}
	for i, check := range checks {
		status := check.status
		if status == CoverageVerified && !result.ReadAt.Before(check.until) {
			status = CoverageStale // An early source can age out while later sources are being checked.
		}
		result.Coverage = append(result.Coverage, SourceCoverage{Source: c.sources[i], Status: status})
		result.Complete = result.Complete && status == CoverageVerified
	}
	return result, nil
}

func (c *Client) verify(ctx context.Context, key keychain.Secret) error {
	me, err := c.request(ctx, key, http.MethodGet, "/api/me", nil, nil)
	if err != nil {
		return err
	}
	actor := field[object](me, "actor")
	if !actorMatches(actor, c.binding.ReaderID, "agent") || field[string](actor, "works_for") != c.binding.HumanID ||
		!isFalse(actor, "approval_app") || !isFalse(me, "curator") || !slices.Equal(field[[]string](me, "scopes"), []string{"read"}) {
		return ErrBinding
	}
	// Signal rejects keys whose actor is inactive. The works_for target needs its own activity check.
	human, err := c.request(ctx, key, http.MethodGet, "/api/actors/"+c.binding.HumanID, nil, nil)
	if err != nil {
		return err
	}
	if !actorMatches(human, c.binding.HumanID, "human") || !human.null("deactivated_at") ||
		field[string](human, "handle") != c.binding.HumanHandle {
		return ErrBinding
	}
	// Coverage events and unexpired leases can outlive the collector's assignment. Check the
	// independently pinned actor with the reader key before requesting any work.
	collector, err := c.request(ctx, key, http.MethodGet, "/api/actors/"+c.binding.CollectorID, nil, nil)
	if err != nil {
		return err
	}
	if !actorMatches(collector, c.binding.CollectorID, "integration") ||
		field[string](collector, "works_for") != c.binding.HumanID ||
		!collector.null("deactivated_at") || !isFalse(collector, "approval_app") {
		return ErrBinding
	}
	return nil
}

func actorMatches(o object, id, kind string) bool {
	return field[string](o, "id") == id && field[string](o, "type") == kind
}
