package approvalserve

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const (
	capabilityInterval = time.Hour
	capabilityRetry    = time.Minute
	capabilityMaxRetry = 15 * time.Minute
)

// CollectorPeer is the locally bound discovery connection when the service
// has no approval-app role. It is not a fallback on app-key failure.
type CollectorPeer struct {
	Origin, Person string
	Read           func(context.Context) (approval.SignalCapabilities, error)
}

type signalPeer struct {
	read      func(context.Context) (approval.SignalCapabilities, error)
	save      func(approval.SignalPeerEntry) error
	build     approval.BeaconBuild
	mu        sync.Mutex
	caps      approval.SignalCapabilities
	failed    map[string]bool
	changed   chan struct{}
	request   chan struct{}
	checkedAt time.Time // written only by the refresh loop (startup refresh runs first)
	nextCheck time.Time
	retry     time.Duration
	problem   approval.SignalPeerCheckProblem
}

func newSignalPeer(build approval.BeaconBuild, read func(context.Context) (approval.SignalCapabilities, error), save func(approval.SignalPeerEntry) error) *signalPeer {
	return &signalPeer{build: build, read: read, save: save, caps: approval.SignalCapabilities{Status: approval.SignalCapabilitiesUnknown}, failed: make(map[string]bool), changed: make(chan struct{}), request: make(chan struct{}, 1)}
}

func (p *signalPeer) start(ctx context.Context, dir, origin, person string) {
	if previous, err := approval.LoadSignalPeer(dir, origin, person); err == nil && previous != nil {
		for _, name := range previous.AdvertisedFailed {
			p.failed[name] = true
		}
	}
	p.refresh(ctx)
}

func (p *signalPeer) current() approval.SignalCapabilities {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.caps
}

func (p *signalPeer) updateSignal() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.changed
}

func (p *signalPeer) policy() approval.CapabilityPolicy {
	return approval.CapabilityPolicy{Gate: p.current, NotFound: func(feature string) {
		p.mu.Lock()
		if p.caps.MissingFor(feature) != "" || p.caps.Unknown() {
			p.mu.Unlock()
			return
		}
		names := p.caps.AdvertisedFor(feature)
		changed := false
		for _, name := range names {
			changed = changed || !p.failed[name]
			p.failed[name] = true
		}
		p.mu.Unlock()
		if changed {
			select {
			case p.request <- struct{}{}:
			default:
			}
		}
	}}
}

func (p *signalPeer) refresh(ctx context.Context) {
	c, err := p.read(ctx)
	if ctx.Err() != nil {
		return
	}
	now := time.Now()
	p.checkedAt = now.UTC()
	if err != nil {
		// A failed check is not a list. The published history retains previous
		// observations, but they do not decide current availability.
		c = approval.SignalCapabilities{Status: approval.SignalCapabilitiesUnknown}
		p.problem = approval.SignalPeerCheckUnavailable
		if errors.Is(err, approval.ErrCapabilitiesInvalid) {
			p.problem = approval.SignalPeerCheckInvalid
		}
		p.retry = min(capabilityMaxRetry, max(capabilityRetry, 2*p.retry))
		p.nextCheck = now.Add(p.retry)
	} else {
		p.problem, p.retry = "", 0
		p.nextCheck = now.Add(capabilityInterval)
	}
	p.mu.Lock()
	old := p.caps
	p.caps = c
	if !slices.Equal(old.Names, p.caps.Names) || old.Unknown() != p.caps.Unknown() || old.Compatible() != p.caps.Compatible() {
		close(p.changed)
		p.changed = make(chan struct{})
	}
	for name := range p.failed {
		if !p.caps.Has(name) {
			delete(p.failed, name)
		}
	}
	p.mu.Unlock()
	p.persist(c)
}

func (p *signalPeer) persist(c approval.SignalCapabilities) {
	p.mu.Lock()
	var failed []string
	for name := range p.failed {
		if c.Has(name) {
			failed = append(failed, name)
		}
	}
	p.mu.Unlock()
	slices.Sort(failed)
	_ = p.save(approval.SignalPeerEntry{CheckedAt: p.checkedAt, Beacon: p.build, SignalCapabilities: c, AdvertisedFailed: failed, CheckProblem: p.problem})
}

func (p *signalPeer) run(ctx context.Context) error {
	timer := time.NewTimer(time.Until(p.nextCheck))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			p.refresh(ctx)
			timer.Reset(time.Until(p.nextCheck))
		case <-p.request:
			// Record the route failure immediately; the pending refresh is already
			// scheduled at the earliest permitted time (including after startup).
			p.persist(p.current())
		}
	}
}
