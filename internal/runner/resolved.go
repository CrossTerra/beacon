package runner

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/lease"
	"github.com/CrossTerra/beacon/internal/outbox"
	"github.com/CrossTerra/beacon/internal/project"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/seal"
	"github.com/CrossTerra/beacon/internal/source"
)

const (
	resolutionDailyCap = 100
	resolutionAge      = 7 * 24 * time.Hour
	resolutionReadTime = 5 * time.Second // shared send lock, so leave time for other sources
)

type resolvableAsk struct {
	entry      outbox.Entry
	source     string
	typ        string
	resolveKey string
	occurredAt time.Time
}

func (r *Runner) resolvableAsks(enabled map[string]source.Resolver) []resolvableAsk {
	if len(enabled) == 0 {
		return nil
	}
	entries := r.Outbox.Entries()
	closed := map[string]bool{}
	for _, e := range entries {
		switch e.State {
		case outbox.Pending, outbox.Sent, outbox.Replayed:
			for _, key := range e.Closes {
				closed[key] = true
			}
		}
	}
	var candidates []resolvableAsk
	for _, e := range entries {
		if e.Kind != outbox.Event || !e.Asks || closed[e.Key] || e.EventID == "" ||
			(e.State != outbox.Sent && e.State != outbox.Replayed) ||
			r.Floor.Get(e.Subject) != seal.None || source.PersonalStem(e.Subject) != "" ||
			(r.Seed != nil && r.Seed.Drops(e.Subject)) {
			continue
		}
		// Check only the ask envelope before looking at its stored decision. Never open a sealed part.
		var b struct {
			Subject string          `json:"subject"`
			Key     string          `json:"key"`
			Type    string          `json:"type"`
			To      []string        `json:"to"`
			By      json.RawMessage `json:"by"`
			Sealed  json.RawMessage `json:"sealed"`
		}
		if json.Unmarshal(e.Body, &b) != nil || b.Subject != e.Subject || b.Key != e.Key || len(b.To) != 1 ||
			b.To[0] != r.Person.Handle || b.By != nil || b.Sealed != nil {
			continue
		}
		name, typ, ok := strings.Cut(b.Type, ".")
		if !ok || enabled[name] == nil || typ == source.Resolved ||
			!(strings.HasPrefix(e.Subject, "github:pr:") || strings.HasPrefix(e.Subject, "jira:")) {
			continue
		}
		// Use current policy for the rule that opened the ask, including older sends from before the option
		// existed. Do not guess whether an earlier rule would have won on an unretained match field.
		var d project.Decision
		if json.Unmarshal(e.Decision, &d) != nil || d.Seal != "" || d.Item.Key != e.Key || d.Item.Subject != e.Subject ||
			d.Item.Source != name || d.Item.Type != typ || d.Item.Own || d.Item.OccurredAt.IsZero() {
			continue
		}
		match := r.Rules.Decide(d.Item)
		if match.Tier != rules.Send || match.Rule.Name != e.Rule || !match.Rule.CloseWhenResolved ||
			r.Rules.GapsAbove(d.Item, match.Rule) {
			continue
		}
		k := fmt.Sprintf("%s:resolved:%x", name, sha256.Sum256([]byte(e.Key)))
		if _, exists := r.Outbox.Get(k); !exists {
			candidates = append(candidates, resolvableAsk{e, name, typ, k, d.Item.OccurredAt})
		}
	}
	return candidates
}

func (r *Runner) closeResolved(ctx context.Context, st lease.Status, found []source.Item) (bool, error) {
	active := func() bool { return ctx.Err() == nil && !r.stopped() && r.Now().Before(st.Until) }
	if !active() || r.Rules == nil || !slices.ContainsFunc(r.Rules.Rules, func(rule *rules.Rule) bool { return rule.CloseWhenResolved }) {
		return false, nil
	}
	enabled := map[string]source.Resolver{}
	for _, s := range r.pass {
		if resolver, ok := s.(source.Resolver); ok && !r.Unaccepted[s.Name()] &&
			slices.ContainsFunc(r.ran, func(p SourcePass) bool { return p.Name == s.Name() && p.Failed == "" && !p.Paused }) {
			enabled[s.Name()] = resolver
		}
	}
	bySubject := map[string][]source.Item{}
	for _, it := range found {
		bySubject[it.Subject] = append(bySubject[it.Subject], it)
	}
	appended := false
	appendClose := func(a resolvableAsk, evidence []source.Item) (bool, error) {
		for _, it := range evidence {
			if !it.IsResolution() || it.Type != source.Resolved || it.Source != a.source || it.Subject != a.entry.Subject ||
				!it.OccurredAt.After(a.occurredAt) ||
				(len(it.CloseOnly) > 0 && !slices.Contains(it.CloseOnly, a.entry.Key)) {
				continue
			}
			// No by, to, metadata, state, title or sealed parts. Each body has exactly one local ask key,
			// so a stale ask already closed elsewhere cannot stop other closes.
			body, err := project.Marshal(&project.Body{Subject: it.Subject, Type: a.source + "." + source.Resolved,
				Key: a.resolveKey, OccurredAt: project.Instant(it.OccurredAt), Open: &project.Open{}, Closes: []project.Ref{{Key: a.entry.Key}}})
			if err != nil {
				return false, err
			}
			if err := r.Outbox.Append(outbox.Event, a.resolveKey, it.Subject, a.entry.Rule, body); err != nil {
				return false, err
			}
			appended = true
			if r.AfterAppend != nil {
				r.AfterAppend(a.resolveKey)
			}
			return true, nil
		}
		return false, nil
	}
	var old []resolvableAsk
	now := r.Now()
	for _, a := range r.resolvableAsks(enabled) {
		if !active() {
			return appended, nil
		}
		closed, err := appendClose(a, bySubject[a.entry.Subject])
		if err != nil {
			return appended, err
		}
		if !closed && a.entry.AppendedAt.Before(now.Add(-resolutionAge)) {
			old = append(old, a)
		}
	}
	if len(old) == 0 {
		return appended, nil
	}
	budget, err := r.Outbox.ResolutionSweep(now)
	if err != nil {
		return appended, err
	}
	// Rotate after the last attempt for each source, and remember even non-terminal or failed reads today.
	slices.SortFunc(old, func(a, b resolvableAsk) int {
		if c := strings.Compare(a.source, b.source); c != 0 {
			return c
		}
		last := budget.Last[a.source]
		if (a.entry.Key > last) != (b.entry.Key > last) {
			if a.entry.Key > last {
				return -1
			}
			return 1
		}
		return strings.Compare(a.entry.Key, b.entry.Key)
	})
	readCtx, cancel := context.WithTimeout(ctx, min(resolutionReadTime, st.Until.Sub(r.Now())))
	defer cancel()
	failed := map[string]bool{}
	for _, a := range old {
		if len(budget.Seen) >= resolutionDailyCap || !active() || readCtx.Err() != nil ||
			r.Now().UTC().Format(time.DateOnly) != now.UTC().Format(time.DateOnly) {
			break
		}
		if budget.Seen[a.resolveKey] || failed[a.source] {
			continue
		}
		budget.Seen[a.resolveKey], budget.Last[a.source] = true, a.entry.Key
		if err := r.Outbox.SaveResolutionSweep(budget); err != nil {
			return appended, err
		}
		evidence, err := enabled[a.source].Resolve(readCtx, a.entry.Subject, a.entry.Key, a.typ)
		if err != nil {
			failed[a.source] = true
			continue
		}
		if active() && readCtx.Err() == nil {
			if _, err := appendClose(a, evidence); err != nil {
				return appended, err
			}
		}
	}
	return appended, nil
}
