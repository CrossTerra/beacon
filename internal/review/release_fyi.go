package review

import (
	"context"
	"net/http"

	"github.com/CrossTerra/beacon/internal/approval"
)

func (s *Site) SetReleaseFYIs(read func(context.Context) ([]approval.ReleaseFYI, error)) {
	s.releaseFYIs = read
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
	rows, err := s.releaseFYIs(r.Context())
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	if _, err := s.lookupSession(r); err != nil {
		s.readSessionError(w, r, err)
		return
	}
	if err != nil {
		http.Error(w, "Unread playbook releases unavailable.", http.StatusServiceUnavailable)
		return
	}
	render(w, "release-fyis", http.StatusOK, rows)
}
