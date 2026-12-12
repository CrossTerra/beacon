package actionexec

import (
	"errors"
	"net/http"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/prgates"
)

func TestDeferredMergeStopReasons(t *testing.T) {
	for _, tc := range []struct{ code, want string }{
		{"already_merged", "merged_otherwise"}, {"not_open", "not_mergeable"},
		{"head_moved", "head_moved"}, {"base_changed", "base_changed"}, {"repository_changed", "repository_changed"},
		{"destination_changed", "destination_changed"}, {"account_mismatch", "account_mismatch"}, {"not_a_user", "not_a_user"},
		{"forbidden", "forbidden"}, {"not_found", "not_found"}, {"unauthorized", "unauthorized"},
		{"changes_requested", "changes_requested"},
		{"unavailable", ""}, {"busy", ""}, {"credential_unavailable", ""},
	} {
		got := MergeStopReason(prgates.Result{}, refusal(tc.code))
		if got != tc.want || got != "" && !approval.ValidMergeStopReason(got) {
			t.Errorf("%s mapped to %q, want %q", tc.code, got, tc.want)
		}
	}
	for _, code := range []string{"deadline_passed", "restart_before_dispatch", "gates_blocked", "final_checks_refused", "stopped", "rejected", "not_merged",
		"person_declined", "proposer_withdrew", "app_restarted", "reply_lost", "server_error", "reply_unclear"} {
		if !approval.ValidMergeStopReason(code) {
			t.Errorf("recorded reason %q is not allowed", code)
		}
	}
	for status := 400; status < 500; status++ {
		if reason := mergeRejection(status); !approval.ValidMergeStopReason(reason) {
			t.Errorf("HTTP %d produced an invalid reason %q", status, reason)
		}
	}
	if MergeStopReason(prgates.Result{}, errors.New("fixture read error")) != "" {
		t.Fatal("a read error is not a stop reason")
	}
}

func TestDeferredStopKeepsAVerifiedBugbotFailure(t *testing.T) {
	g := func(state prgates.State, reason string) prgates.Gate {
		return prgates.Gate{State: state, Reason: reason}
	}
	r := prgates.Result{Gates: prgates.Gates{Head: g(prgates.Pass, "head_verified"), CI: g(prgates.Pass, "checks_passed_or_skipped"),
		Reviews: g(prgates.Fail, "reviews_unavailable"), BugbotCheck: g(prgates.Fail, "bugbot_check_not_successful"),
		BugbotThreads: g(prgates.Fail, "bugbot_threads_unavailable")}}
	got := DeferredStopGates(approval.MergeEvidenceWriteTokenCheckRuns, r, false)
	want := approval.MergeGates{"head_verified", "checks_passed_or_skipped", "not_evaluated", "bugbot_check_not_successful", "not_evaluated", "not_evaluated"}
	if got != want || !got.Valid() {
		t.Fatalf("got %v, want %v", got, want)
	}
	r.Gates.Reviews = g(prgates.Fail, "changes_requested") // another stop reason wins
	want[2] = "changes_requested"
	if got := DeferredStopGates(approval.MergeEvidenceWriteTokenCheckRuns, r, false); got != want || MergeStopReason(r, nil) != "changes_requested" {
		t.Fatalf("another stop dropped the verified Bugbot gate: %v", got)
	}
	if DeferredStopGates(approval.MergeEvidenceBugbotRollup, r, false) != (approval.MergeGates{}) {
		t.Fatal("an incomplete snapshot was kept for other evidence")
	}
	r.Gates.Reviews = g(prgates.Fail, "reviews_unavailable")
	if DeferredMergeStopReason(approval.MergeEvidenceWriteTokenCheckRuns, r, nil) != approval.BugbotNotSuccessful ||
		DeferredMergeStopReason(approval.MergeEvidenceBugbotRollup, r, nil) != "" {
		t.Fatal("the Bugbot stop is limited to write-token evidence")
	}
}

func TestDeferredReadRefusalDoesNotMistakeThrottlingForPermission(t *testing.T) {
	for _, tc := range []struct {
		status                       int
		message, header, value, want string
	}{
		{401, "Bad credentials", "", "", "unauthorized"},
		{404, "Not Found", "", "", ""}, // only an anchor 404 is terminal
		{403, "Resource not accessible by personal access token", "", "", "forbidden"},
		{403, "Forbidden", "X-RateLimit-Remaining", "99", "forbidden"},
		{403, "Forbidden", "X-RateLimit-Remaining", "0", ""},
		{403, "Forbidden", "Retry-After", "60", ""},
		{403, "You have exceeded a secondary rate limit.", "", "", ""},
		{403, "", "", "", ""},
		{429, "Forbidden", "", "", ""},
		{503, "Forbidden", "", "", ""},
	} {
		ans := answer{status: tc.status, body: []byte(`{"message":"` + tc.message + `"}`), header: make(http.Header)}
		if tc.header != "" {
			ans.header.Set(tc.header, tc.value)
		}
		if got := githubReadStop(ans); got != tc.want {
			t.Errorf("HTTP %d with %q and %s: got %q, want %q", tc.status, tc.message, tc.header, got, tc.want)
		}
	}
}

func TestDeferredFinalSlotsBusyDoesNotClaim(t *testing.T) {
	m := mergeTest(t)
	req := m.p.Request
	req.Params["when_ready"] = true
	p, err := m.j.Add(req, approval.PeerLabel{}, m.at)
	requireOK(t, err)
	f, err := approval.Freeze(p, approval.Binding{Origin: githubHost, Account: "github:user:123",
		Destination: approval.Object{"repository_id": int64(456), "pr": int64(140), "base": "main"}}, "")
	requireOK(t, err)
	requireOK(t, m.j.ApproveAll([]approval.Frozen{f}, []byte("fixture-credential"), nil, m.at))
	v := mustView(t, m.j, p.ID, m.at)
	for i := 0; i < cap(m.h.final.slots); i++ {
		leave, err := m.h.final.enter()
		requireOK(t, err)
		defer leave()
	}
	token := secret("fixture-write")
	defer token.Clear()
	err = m.h.MergeReady(t.Context(), t.Context(), m.j, v, token, func() { t.Fatal("released the parked credential before a claim") })
	if !errors.Is(err, ErrDeferredMergeRead) {
		t.Fatalf("saturated final read slots: %v", err)
	}
	after := mustView(t, m.j, p.ID, m.at)
	if after.Status != "waiting" || after.Version != v.Version || m.f.requests != 0 {
		t.Fatal("saturated final reads consumed the wait or contacted GitHub")
	}
}
