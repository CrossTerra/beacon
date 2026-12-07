package main

import (
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestMCPDeferredMergeStatus(t *testing.T) {
	const id = "apr_01m7wyd4m0f858m2ga1850m2ga"
	gates := approval.MergeGates{"head_verified", "checks_passed_or_skipped", "no_changes_requested", "bugbot_check_successful", "no_unresolved_bugbot_threads", "clean"}
	for _, status := range []string{"waiting", "blocked", "needs_reapproval", "executed", "failed", "expired"} {
		in := approval.Object{"id": id, "version": int64(2), "status": status, "when_ready": true,
			"deadline": "2026-12-06T18:00:00.000Z", "gate_reasons": gates.Wire(), "reason": "check command on HOSTILE URL",
			"native": "github:merge:" + strings.Repeat("a", 40)}
		out := projectMCPActionStatus(id, in, approval.Origin{})
		if out["status"] != status || out["deadline"] != in["deadline"] || out["gate_reasons"] == nil || out["reason"] != nil || (out["native"] != nil) != (status == "executed") {
			t.Fatalf("bad deferred merge projection: %v", out)
		}
		bad := gates
		bad[2] = "HOSTILE REVIEW TEXT"
		in["gate_reasons"] = bad.Wire()
		if projectMCPActionStatus(id, in, approval.Origin{})["gate_reasons"] != nil {
			t.Fatal("passed through unrecognized gate evidence")
		}
	}
}
