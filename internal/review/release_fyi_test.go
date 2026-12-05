package review

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestReleaseFYIPageRequiresSignIn(t *testing.T) {
	s, _ := site(t, false, func() time.Time { return start })
	calls := 0
	s.SetReleaseFYIs(func(context.Context) ([]approval.ReleaseFYI, error) {
		calls++
		return []approval.ReleaseFYI{{ID: sentEventID, Scope: "org", Release: 3, ReleasedAt: start}}, nil
	})
	expectStatus(t, request(s, s.request(http.MethodGet, approval.ReleaseFYIPath, nil)), http.StatusUnauthorized)
	if calls != 0 {
		t.Fatal("unsigned request reached the owner queue")
	}
	page := getPage(t, s, signIn(t, s), approval.ReleaseFYIPath)
	assertContains(t, page, "Unread playbook releases", "does not mark releases as read", "org release 3", `id="`+sentEventID+`"`)
}
