package jira

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/source"
)

func terminalStatus(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "done", "resolved", "closed":
		return true
	}
	return false
}

func (iss issue) inTerminalStatus() bool { return iss.done || terminalStatus(iss.status) }

func (iss issue) resolutionItem(name string, histories []history, status statusLookup) (source.Item, bool) {
	resolution := strings.TrimSpace(iss.resolution)
	var at time.Time
	if resolution != "" && !strings.EqualFold(resolution, "unresolved") {
		at, _ = parseJiraTime(iss.resolutionDate)
	}
	if t := iss.terminalTransition(histories, status, at); t.After(at) {
		at = t
	}
	if at.IsZero() {
		return source.Item{}, false
	}
	return source.Resolution(name, "jira:"+iss.key, strconv.FormatInt(at.UnixNano(), 10), at), true
}

// terminalTransition walks back from the current terminal status in the issue's sorted history.
// Changes between statuses Beacon already recognizes as terminal do not start a new resolution.
// Unknown past categories or a gap in the chain cannot establish when it was entered. A transition at or
// before a confirmed resolution date can't improve that evidence, so it needs no lookup.
func (iss issue) terminalTransition(histories []history, lookup statusLookup, after time.Time) time.Time {
	if !iss.inTerminalStatus() {
		return time.Time{}
	}
	same := func(id, name, otherID, otherName string) bool {
		if id != "" && otherID != "" {
			return id == otherID
		}
		return name != "" && strings.EqualFold(strings.TrimSpace(name), strings.TrimSpace(otherName))
	}
	id, name := iss.statusID, iss.status
	for i := len(histories) - 1; i >= 0; i-- {
		h := histories[i]
		if !h.created.After(after) {
			break
		}
		for _, c := range h.items {
			if c.field != "status" {
				continue
			}
			if !same(c.to, c.toString, id, name) || (c.from == "" && strings.TrimSpace(c.fromString) == "") {
				return time.Time{}
			}
			if !same(c.from, c.fromString, iss.statusID, iss.status) && !terminalStatus(c.fromString) {
				switch lookup(c.from) {
				case statusActive:
					return h.created
				case statusTerminal:
					// Continue across the terminal-to-terminal move.
				default:
					return time.Time{}
				}
			}
			id, name = c.from, c.fromString
		}
	}
	return time.Time{}
}

type statusKind uint8

const (
	statusUnknown statusKind = iota
	statusActive
	statusTerminal
	statusLookupLimit = 16
)

type statusLookup func(id string) statusKind

// Jira's issue changelog contains status IDs and labels, not historical categories. Read only IDs found
// in a scoped issue's history. Cache and bound the lookups for one collection or sweep check; unavailable
// metadata never proves a transition. As with the issue read, this uses Jira's current view of the workflow.
func (s *Source) statusLookup(ctx context.Context, secret keychain.Secret) statusLookup {
	cache := map[string]statusKind{}
	return func(id string) statusKind {
		if kind, ok := cache[id]; ok {
			return kind
		}
		if len(cache) >= statusLookupLimit || !statusIDPattern.MatchString(id) {
			return statusUnknown
		}
		kind := s.readStatusKind(ctx, secret, id)
		cache[id] = kind
		return kind
	}
}

func (s *Source) readStatusKind(ctx context.Context, secret keychain.Secret, id string) statusKind {
	raw, err := s.get(ctx, secret, s.base+"/rest/api/3/status/"+id)
	var status struct {
		ID             flexID `json:"id"`
		Name           string `json:"name"`
		StatusCategory struct {
			Key string `json:"key"`
		} `json:"statusCategory"`
	}
	if err != nil || json.Unmarshal(raw, &status) != nil || status.ID.String() != id {
		return statusUnknown
	}
	if status.StatusCategory.Key == "done" || terminalStatus(status.Name) {
		return statusTerminal
	}
	switch status.StatusCategory.Key {
	case "new", "indeterminate":
		return statusActive
	default:
		return statusUnknown
	}
}

// Resolve reads the exact configured issue and, for a terminal status, its status history.
func (s *Source) Resolve(ctx context.Context, subject, _, _ string) ([]source.Item, error) {
	key, ok := strings.CutPrefix(subject, "jira:")
	if !ok || !s.scope.allowsKey(key) {
		return nil, nil
	}
	if s.creds == nil || s.http == nil || s.http.HTTP == nil {
		return nil, errors.New("jira: the source has no credential or client")
	}
	secret, err := s.creds()
	if err != nil {
		return nil, err
	}
	defer secret.Clear()
	raw, err := s.get(ctx, secret, s.base+"/rest/api/3/issue/"+url.PathEscape(key)+"?fields=status,resolution,resolutiondate")
	if unavailable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	iss, err := decodeIssue(raw, "")
	if err != nil || iss.key != key {
		return nil, err
	}
	var histories []history
	if iss.inTerminalStatus() {
		histories, err = s.changelog(ctx, secret, key)
		if err != nil {
			return nil, err
		}
	}
	if it, ok := iss.resolutionItem(s.name, histories, s.statusLookup(ctx, secret)); ok {
		return []source.Item{it}, nil
	}
	return nil, nil
}
