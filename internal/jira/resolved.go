package jira

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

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

func (iss issue) resolutionItem(name string, histories []history) (source.Item, bool) {
	resolution := strings.TrimSpace(iss.resolution)
	var at time.Time
	if resolution != "" && !strings.EqualFold(resolution, "unresolved") {
		at, _ = parseJiraTime(iss.resolutionDate)
	}
	if t := iss.terminalTransition(histories); t.After(at) {
		at = t
	}
	if at.IsZero() {
		return source.Item{}, false
	}
	return source.Resolution(name, "jira:"+iss.key, strconv.FormatInt(at.UnixNano(), 10), at), true
}

// terminalTransition walks back from the current terminal status in the issue's sorted history.
// Changes between statuses Beacon already recognizes as terminal do not start a new resolution.
// A mismatch with the current status or a gap in that chain cannot establish when it was entered.
func (iss issue) terminalTransition(histories []history) time.Time {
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
		for _, c := range h.items {
			if c.field != "status" {
				continue
			}
			if !same(c.to, c.toString, id, name) || (c.from == "" && strings.TrimSpace(c.fromString) == "") {
				return time.Time{}
			}
			if same(c.from, c.fromString, iss.statusID, iss.status) || terminalStatus(c.fromString) {
				id, name = c.from, c.fromString
				continue
			}
			return h.created
		}
	}
	return time.Time{}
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
	if it, ok := iss.resolutionItem(s.name, histories); ok {
		return []source.Item{it}, nil
	}
	return nil, nil
}
