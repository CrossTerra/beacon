package main

import (
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestMCPRunRefusedAndQueuedStatus(t *testing.T) {
	const id, runner, holder = "apr_01m7wyd4m0f858m2ga1850m2ga", "run_01m7x1v080ec1r60r30c1g60r3", "run_01m7x1v080ec1r60r30c1g60r4"
	refused := approval.Object{"id": id, "version": int64(2), "status": "refused", "runner_id": runner, "refusal": "continue_other_target"}
	out := projectMCPActionStatus(id, refused, approval.Origin{})
	if out["status"] != "refused" || out["refusal"] != "continue_other_target" || out["message"] == nil || out["runner_id"] != runner {
		t.Fatalf("refused run projection: %v", out)
	}
	if !actProposalEnded(out) {
		t.Fatal("a refused run did not end act wait --until ended")
	}
	refused["refusal"] = "HOSTILE TEXT"
	if out := projectMCPActionStatus(id, refused, approval.Origin{}); out["refusal"] != nil || out["status"] != "refused" {
		t.Fatalf("passed through an unrecognized refusal: %v", out)
	}
	for _, status := range []string{"pending", "approved"} {
		queued := approval.Object{"id": id, "version": int64(2), "status": status, "runner_id": runner, "waiting_on": "checkout", "checkout_holder": holder}
		out := projectMCPActionStatus(id, queued, approval.Origin{})
		if out["waiting_on"] != "checkout" || out["checkout_holder"] != holder || actProposalEnded(out) {
			t.Fatalf("queued run projection: %v", out)
		}
		queued["checkout_holder"] = "HOSTILE TEXT"
		if out := projectMCPActionStatus(id, queued, approval.Origin{}); out["checkout_holder"] != nil || out["waiting_on"] != "checkout" {
			t.Fatalf("passed through an unrecognized holder: %v", out)
		}
	}
	expired := approval.Object{"id": id, "version": int64(3), "status": "expired", "runner_id": runner, "reason": approval.StartWindowPassed}
	out = projectMCPActionStatus(id, expired, approval.Origin{})
	if out["reason"] != approval.StartWindowPassed || out["message"] == nil || !actProposalEnded(out) {
		t.Fatalf("expired queued approval projection: %v", out)
	}
}
