package jira

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/CrossTerra/beacon/internal/source"
)

func (iss issue) resolutionItem(name string) (source.Item, bool) {
	status := strings.ToLower(strings.TrimSpace(iss.status))
	resolution := strings.TrimSpace(iss.resolution)
	if !iss.done && status != "done" && status != "resolved" && status != "closed" &&
		(resolution == "" || strings.EqualFold(resolution, "unresolved")) {
		return source.Item{}, false
	}
	at, err := parseJiraTime(iss.updated)
	if err != nil || at.IsZero() {
		return source.Item{}, false
	}
	return source.Resolution(name, "jira:"+iss.key, strconv.FormatInt(at.UnixNano(), 10), at), true
}

// Resolve reads only status, resolution and the version marker for the exact configured issue.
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
	raw, err := s.get(ctx, secret, s.base+"/rest/api/3/issue/"+url.PathEscape(key)+"?fields=status,resolution,updated")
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
	if it, ok := iss.resolutionItem(s.name); ok {
		return []source.Item{it}, nil
	}
	return nil, nil
}
