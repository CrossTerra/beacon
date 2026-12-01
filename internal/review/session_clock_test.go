package review

import (
	"net/http"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestLiveSessionGainsNoLifetimeWhenClockMovesBack(t *testing.T) {
	at := start
	s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	cookie := softSignIn(t, s, key)
	hash := sessionHash(cookie.Value)
	deadline := s.sessions.active[hash].deadline()
	at = deadline.Add(-5 * time.Minute)
	expectStatus(t, sessionGet(s, cookie, "/"), http.StatusOK)
	// Still live and never pruned: rolling the clock back must not reset the
	// lifetime to nearly 30 days just because its wall deadline is far away.
	at = start.Add(time.Minute)
	expectStatus(t, sessionGet(s, cookie, "/"), http.StatusOK)
	if sess, ok := s.sessions.active[hash]; !ok || !sess.deadline().Equal(deadline) || deadline.Sub(s.sessions.clock.seen) != 5*time.Minute {
		t.Fatal("a live session gained lifetime after clock rollback")
	}
}
