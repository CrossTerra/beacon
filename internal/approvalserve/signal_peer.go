package approvalserve

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const capabilityInterval = time.Hour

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
}

func newSignalPeer(build approval.BeaconBuild, read func(context.Context) (approval.SignalCapabilities, error), save func(approval.SignalPeerEntry) error) *signalPeer {
	return &signalPeer{build: build, read: read, save: save, failed: make(map[string]bool), changed: make(chan struct{}), request: make(chan struct{}, 1)}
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
	c, _ := p.read(ctx)
	if ctx.Err() != nil {
		return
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
	p.checkedAt = time.Now().UTC()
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
	_ = p.save(approval.SignalPeerEntry{CheckedAt: p.checkedAt, Beacon: p.build, SignalCapabilities: c, AdvertisedFailed: failed})
}

func (p *signalPeer) run(ctx context.Context) error {
	var lastTriggered time.Time
	timer := time.NewTimer(capabilityInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			p.refresh(ctx)
			timer.Reset(capabilityInterval)
		case <-p.request:
			// Allow one early refresh, but a broken route cannot turn every poll into a probe.
			if time.Since(lastTriggered) >= capabilityInterval {
				p.refresh(ctx)
				lastTriggered = time.Now()
				timer.Reset(capabilityInterval)
			} else {
				p.persist(p.current())
			}
		}
	}
}
