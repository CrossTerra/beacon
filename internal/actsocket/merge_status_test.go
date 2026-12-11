package actsocket

import (
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestStatusShowsWriteTokenBugbotEvidence(t *testing.T) {
	view := func(status, reason, bugbot string, mode approval.MergeEvidence) approval.View {
		return approval.View{Proposal: approval.Proposal{Request: approval.Request{Type: approval.Merge, Params: approval.Object{
			"when_ready": true, "deadline": "2026-12-06T18:00:00.000Z"}}, ID: "apr_01m7wyd4m0f858m2ga1850m2ga", Status: status, Version: 2},
			Frozen: &approval.Frozen{MergeEvidence: mode}, MergeReason: reason,
			GateReasons: approval.MergeGates{"head_verified", "checks_passed_or_skipped", "no_changes_requested", bugbot, "no_unresolved_bugbot_threads", "clean"}}
	}
	for _, tc := range []struct {
		name                 string
		v                    approval.View
		evidence, waiting, r any
	}{
		{"pending", view("waiting", "", "bugbot_check_pending", approval.MergeEvidenceWriteTokenCheckRuns), "write_token_check_runs", "bugbot_pending", nil},
		{"absent", view("waiting", "", "bugbot_check_missing", approval.MergeEvidenceWriteTokenCheckRuns), "write_token_check_runs", "bugbot_pending", nil},
		{"read", view("waiting", "", "bugbot_check_successful", approval.MergeEvidenceWriteTokenCheckRuns), "write_token_check_runs", nil, nil},
		{"not successful", view("blocked", "bugbot_not_successful", "bugbot_check_not_successful", approval.MergeEvidenceWriteTokenCheckRuns), "write_token_check_runs", nil, "bugbot_not_successful"},
		{"other evidence", view("waiting", "", "bugbot_check_pending", approval.MergeEvidenceBugbotRollup), nil, nil, nil},
	} {
		out := proposalStatus(tc.v)
		if out["bugbot_evidence"] != tc.evidence || out["waiting_reason"] != tc.waiting || out["reason"] != tc.r {
			t.Errorf("%s: got %v", tc.name, out)
		}
	}
}
