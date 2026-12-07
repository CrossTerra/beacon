package review

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/CrossTerra/beacon/internal/approval"
)

// SetReleaseFYIs provides a snapshot of the background inbox. Listing FYIs
// must not fetch from Signal or wait for a poll to finish.
func (s *Site) SetReleaseFYIs(read func(context.Context) ([]approval.ReleaseFYI, error)) {
	s.releaseFYIs = read
}

type releaseFYIPage struct {
	Rows, Recent []approval.ReleaseFYI
	More         int
	SignalURL    string
	Unavailable  bool
}

func (s *Site) showReleaseFYIs(w http.ResponseWriter, r *http.Request) {
	if _, err := s.lookupSessionWithReadLease(r); err != nil {
		s.readSessionError(w, r, err)
		return
	}
	if s.releaseFYIs == nil || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	rows, err := s.releaseFYIs(r.Context())
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	sess, sessionErr := s.lookupSession(r)
	if sessionErr != nil {
		s.readSessionError(w, r, sessionErr)
		return
	}
	page := releaseFYIPage{Rows: rows, Unavailable: err != nil}
	var missing approval.MissingCapability
	if errors.As(err, &missing) {
		playbookResult(w, http.StatusServiceUnavailable, missing.Error())
		return
	}
	if s.playbook != nil {
		inbox, ok := s.playbook.Inbox()
		if ok {
			page.More, page.SignalURL = inbox.MoreFYIs, inbox.SignalURL
		}
		if sess.Kind == viaPasskey && s.playbook.RecentFYIs != nil {
			page.Recent = slices.DeleteFunc(s.playbook.RecentFYIs(), func(f approval.ReleaseFYI) bool {
				return slices.ContainsFunc(rows, func(row approval.ReleaseFYI) bool { return row.ID == f.ID })
			})
		}
	}
	status := http.StatusOK
	if page.Unavailable {
		status = http.StatusServiceUnavailable
	}
	render(w, "release-fyis", status, page)
}

const releaseFYIDetailPath = approval.ReleaseFYIPath + "/detail"

type releaseFYIDetailPage struct {
	ID, CSRF, RestoreURL, SignalURL string
	CanOpen                         bool
	Detail                          *approval.ReleaseFYIDetail
}

func (s *Site) showReleaseFYIDetail(w http.ResponseWriter, r *http.Request, sess session) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	id := q.Get("id")
	if s.playbook == nil || s.playbook.OpenFYI == nil || err != nil || !onlyPlaybookFields(q, "id") || !approval.ValidID(id, "evt") {
		http.NotFound(w, r)
		return
	}
	page := releaseFYIDetailPage{ID: id, CSRF: sess.csrf, CanOpen: sess.Kind == viaPasskey}
	if inbox, ok := s.playbook.Inbox(); ok {
		page.SignalURL = inbox.SignalURL
	}
	render(w, "release-fyi-detail", http.StatusOK, page)
}

func (s *Site) openReleaseFYI(w http.ResponseWriter, r *http.Request, sess session) {
	if s.playbook == nil || s.playbook.OpenFYI == nil || sess.Kind != viaPasskey {
		playbookResult(w, http.StatusForbidden, "Sign in with your passkey to open and mark a release FYI as read.")
		return
	}
	id := r.PostForm.Get("id")
	if r.URL.RawQuery != "" || !onlyPlaybookFields(r.PostForm, "id", "csrf") || !approval.ValidID(id, "evt") {
		http.NotFound(w, r)
		return
	}
	if s.playbook.unsupported(w, "playbook_fyi") {
		return
	}
	deadline, err := reviewWorkDeadline(w, playbookChangeReadBudget)
	if err != nil {
		playbookResult(w, http.StatusServiceUnavailable, "Beacon could not start the FYI read.")
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	detail, err := s.playbook.OpenFYI(ctx, id)
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	if _, err := s.lookupSession(r); err != nil {
		s.readSessionError(w, r, err)
		return
	}
	if errors.Is(err, approval.ErrPlaybookNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil || detail.ID != id || !detail.Valid() {
		playbookResult(w, http.StatusServiceUnavailable, "Beacon could not open this release FYI. Signal may already have marked it as read; opening it again preserves its first read time.")
		return
	}
	q := url.Values{"scope": {detail.Scope}, "release": {strconv.FormatInt(detail.Release-1, 10)}, "base": {detail.ID}}
	if detail.BaseEvent != "" {
		q.Set("target", detail.BaseEvent)
	}
	render(w, "release-fyi-detail", http.StatusOK, releaseFYIDetailPage{Detail: &detail, RestoreURL: "/playbook/restore?" + q.Encode()})
}
