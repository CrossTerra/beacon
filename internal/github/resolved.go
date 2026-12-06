package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/source"
)

func (pr pull) matches(h hit) bool {
	return pr.Number == h.n && pr.Base != nil && pr.Base.Repo != nil && strings.EqualFold(pr.Base.Repo.FullName, h.owner+"/"+h.name)
}

func (pr pull) resolution(name string) (source.Item, bool) {
	if !pr.Merged && !strings.EqualFold(pr.State, "closed") {
		return source.Item{}, false
	}
	date := pr.Closed
	if pr.Merged && pr.MergedAt != "" {
		date = pr.MergedAt
	}
	at, err := parseTime(date)
	if err != nil {
		return source.Item{}, false
	}
	subject := fmt.Sprintf("github:pr:%s/%s#%d", pr.owner, pr.name, pr.Number)
	return source.Resolution(name, subject, strconv.FormatInt(at.UnixNano(), 10), at), true
}

type reviewTargetKey struct{ user, team string }

func targetOf(e timelineEvent) reviewTargetKey {
	u, t := reviewTarget(e)
	return reviewTargetKey{strings.ToLower(u), t}
}

func (in buildInput) resolutions(since time.Time) []source.Item {
	if it, ok := in.PR.resolution(in.Name); ok {
		if !it.OccurredAt.Before(since) {
			return []source.Item{it}
		}
		return nil
	}
	if in.PR.Merged || !strings.EqualFold(in.PR.State, "open") {
		return nil
	}
	// Use exact request IDs from the timeline. A withdrawal proves that specific target is settled;
	// it never stands in for a withdrawal of another reviewer or for a response to a mention.
	withdrawn := map[reviewTargetKey]time.Time{}
	for _, e := range in.Timeline {
		if e.Event == "review_request_removed" {
			target, at := targetOf(e), eventTime(e)
			if at.After(withdrawn[target]) {
				withdrawn[target] = at
			}
		}
	}
	reviewed := map[string]time.Time{}
	var latestReview time.Time
	for _, r := range in.Reviews {
		switch strings.ToUpper(r.State) {
		case "APPROVED", "CHANGES_REQUESTED", "COMMENTED":
		default:
			continue
		}
		at, err := parseTime(r.SubmittedAt)
		login := strings.ToLower(loginOf(r.User))
		if err != nil || login == "" {
			continue
		}
		if at.After(reviewed[login]) {
			reviewed[login] = at
		}
		if at.After(latestReview) {
			latestReview = at
		}
	}
	pending := map[string]bool{}
	for _, u := range in.PR.RequestedReviewers {
		pending[strings.ToLower(u.Login)] = true
	}
	for i := range in.PR.RequestedTeams {
		pending[in.PR.RequestedTeams[i].key()] = true
	}
	var out []source.Item
	for _, e := range in.Timeline {
		if e.Event != "review_requested" || e.ID.String() == "" {
			continue
		}
		target, requested := targetOf(e), eventTime(e)
		if requested.IsZero() || (target.user == "") == (target.team == "") {
			continue
		}
		at := withdrawn[target]
		if !at.After(requested) {
			switch {
			case target.user != "" && in.PR.RequestedReviewers != nil && !pending[target.user]:
				at = reviewed[target.user]
			case target.team != "" && in.PR.RequestedTeams != nil && !pending[target.team]:
				// GitHub no longer lists that team request. A later submitted review plus the
				// cleared request is evidence; a review alone cannot establish team satisfaction.
				at = latestReview
			}
		}
		if !at.After(requested) || at.Before(since) {
			continue
		}
		req, err := in.item(TypeReviewRequested, "timeline:"+e.ID.String(), "", requested, "", "", false)
		if err == nil {
			out = append(out, source.Resolution(in.Name, req.Subject, "timeline:"+e.ID.String()+":"+strconv.FormatInt(at.UnixNano(), 10), at, req.Key))
		}
	}
	return out
}

var prSubject = regexp.MustCompile(`^github:pr:([A-Za-z0-9_-]+)/([A-Za-z0-9_.-]+)#([1-9][0-9]*)$`)

// Resolve checks the current PR (and review evidence only for a review ask). A missing or unreadable object
// is not a resolution. Use the same read scope, rate limiter and response handling as the regular pass.
func (s *Source) Resolve(ctx context.Context, subject, askKey, askType string) ([]source.Item, error) {
	m := prSubject.FindStringSubmatch(subject)
	if m == nil || m[2] == "." || m[2] == ".." || !s.scope.allowsRepo(m[1], m[2]) {
		return nil, nil
	}
	n, err := strconv.Atoi(m[3])
	if err != nil || n <= 0 {
		return nil, nil
	}
	if s.token == nil || s.http == nil || s.http.HTTP == nil {
		return nil, errors.New("github: the source has no token or client")
	}
	secret, err := s.token()
	if err != nil {
		return nil, err
	}
	defer secret.Clear()
	h := hit{owner: m[1], name: m[2], n: n}
	raw, _, err := s.get(ctx, secret, fmt.Sprintf("%s/repos/%s/%s/pulls/%d", s.base, url.PathEscape(h.owner), url.PathEscape(h.name), h.n))
	if unavailable(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var pr pull
	if json.Unmarshal(raw, &pr) != nil {
		return nil, errors.New("github: a pull request could not be read")
	}
	if !pr.matches(h) {
		return nil, nil
	}
	pr.owner, pr.name = h.owner, h.name
	if it, ok := pr.resolution(s.name); ok {
		return []source.Item{it}, nil
	}
	if askType != TypeReviewRequested || !strings.EqualFold(pr.State, "open") || pr.Merged {
		return nil, nil
	}
	// Pagination trusts only the repository ID learned from this exact PR read.
	s.scope.forget()
	s.scope.learn(pr.Base.Repo.ID, pr.Base.Repo.FullName, h.owner, h.name)
	timeline, err := s.timeline(ctx, secret, h)
	if err != nil {
		return nil, err
	}
	reviews, err := s.reviews(ctx, secret, h)
	if err != nil {
		return nil, err
	}
	in := buildInput{Name: s.name, PR: pr, Timeline: timeline, Reviews: reviews}
	for _, it := range in.resolutions(time.Time{}) {
		if len(it.CloseOnly) == 1 && it.CloseOnly[0] == askKey {
			return []source.Item{it}, nil
		}
	}
	return nil, nil
}
