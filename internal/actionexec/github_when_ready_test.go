package actionexec

import (
	"errors"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/prgates"
)

func TestDeferredMergeStopReasons(t *testing.T) {
	for _, tc := range []struct{ code, want string }{
		{"already_merged", "merged_otherwise"}, {"not_open", "not_mergeable"},
		{"head_moved", "head_moved"}, {"base_changed", "base_changed"}, {"repository_changed", "repository_changed"},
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
