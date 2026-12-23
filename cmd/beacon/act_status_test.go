package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
)

func TestActStatusDeferredMerge(t *testing.T) {
	const id = "apr_01m7wyd4m0f858m2ga1850m2ga"
	gates := approval.MergeGates{"head_verified", "checks_passed_or_skipped", "no_changes_requested", "bugbot_check_successful", "no_unresolved_bugbot_threads", "clean"}
	for _, status := range []string{"waiting", "blocked", "needs_reapproval", "executed", "failed", "expired"} {
		in := approval.Object{"id": id, "version": int64(2), "status": status, "when_ready": true,
			"deadline": "2026-12-06T18:00:00.000Z", "gate_reasons": gates.Wire(), "reason": "check command on HOSTILE URL",
			"native": "github:merge:" + strings.Repeat("a", 40)}
		out := projectActionStatus(id, in, approval.Origin{})
		if out["status"] != status || out["deadline"] != in["deadline"] || out["gate_reasons"] == nil || out["reason"] != nil || (out["native"] != nil) != (status == "executed") {
			t.Fatalf("bad deferred merge projection: %v", out)
		}
		bad := gates
		bad[2] = "HOSTILE REVIEW TEXT"
		in["gate_reasons"] = bad.Wire()
		if projectActionStatus(id, in, approval.Origin{})["gate_reasons"] != nil {
			t.Fatal("passed through unrecognized gate evidence")
		}
	}
}

func TestActStatusDeferredMergeWriteTokenBugbot(t *testing.T) {
	const id = "apr_01m7wyd4m0f858m2ga1850m2ga"
	in := approval.Object{"id": id, "version": int64(2), "status": "waiting", "when_ready": true, "deadline": "2026-12-06T18:00:00.000Z",
		"bugbot_evidence": "write_token_check_runs", "waiting_reason": "bugbot_pending"}
	if out := projectActionStatus(id, in, approval.Origin{}); out["bugbot_evidence"] != "write_token_check_runs" || out["waiting_reason"] != "bugbot_pending" {
		t.Fatalf("write-token Bugbot evidence was not projected: %v", out)
	}
	in["status"], in["reason"] = "blocked", "bugbot_not_successful"
	if out := projectActionStatus(id, in, approval.Origin{}); out["reason"] != "bugbot_not_successful" || out["waiting_reason"] != nil {
		t.Fatalf("the fixed stop reason was not projected: %v", out)
	}
	in["bugbot_evidence"], in["waiting_reason"], in["status"] = "HOSTILE TEXT", "HOSTILE TEXT", "waiting"
	if out := projectActionStatus(id, in, approval.Origin{}); out["bugbot_evidence"] != nil || out["waiting_reason"] != nil {
		t.Fatalf("passed through unrecognized evidence: %v", out)
	}
}

func TestActStatusDeferredMergePasskeyAttentionAfterLapse(t *testing.T) {
	dir, j, origin := actFixture(t, actsocket.Options{})
	at := signalSetupTime
	p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"repo": "fixture/repo", "number": int64(1), "base": "main", "head": strings.Repeat("a", 40), "method": "rebase", "when_ready": true,
	}}, approval.PeerLabel{}, at)
	must(t, err)
	frozen, err := approval.Freeze(p, approval.Binding{Origin: "https://github.fixture.test", Account: "github:user:123",
		Destination: approval.Object{"repository_id": int64(456), "pr": int64(1), "base": "main"}}, "")
	must(t, err)
	must(t, j.ApproveAll([]approval.Frozen{frozen}, []byte("fixture"), nil, at))

	status := func() approval.Object {
		return socketStatus(t, dir, p.ID)
	}
	attention := func() approval.Object {
		wire, err := actsocket.Call(t.Context(), dir, approval.Object{"op": "approval-attention"}, 0)
		must(t, err)
		out, err := approval.ParseObject(wire)
		must(t, err)
		return out
	}
	if got := status(); got["status"] != "waiting" || got["waiting_on"] != nil || got["review_url"] != nil {
		t.Fatalf("approved merge needs no passkey while waiting on checks: %v", got)
	}
	if got := attention(); got["waiting_on_passkey"] != int64(0) || !reflect.DeepEqual(got["pending_proposals"], []any{}) {
		t.Fatalf("approved wait should not appear in attention: %v", got)
	}
	must(t, j.Shutdown(at)) // lapse the durable, unclaimed approval
	link := origin.URL() + "/p/" + p.ID
	if got := status(); got["status"] != "needs_reapproval" || got["waiting_on"] != "passkey" || got["review_url"] != link {
		t.Fatalf("lapsed wait needs fresh passkey approval: %v", got)
	}
	want := []any{approval.Object{"proposal_id": p.ID, "status": "needs_reapproval", "waiting_on": "passkey", "review_url": link}}
	if got := attention(); got["waiting_on_passkey"] != int64(1) || !reflect.DeepEqual(got["pending_proposals"], want) {
		t.Fatalf("lapsed wait missing from attention: %v", got)
	}
}

func TestActStatusRunRefusedAndQueued(t *testing.T) {
	const id, runner, holder = "apr_01m7wyd4m0f858m2ga1850m2ga", "run_01m7x1v080ec1r60r30c1g60r3", "run_01m7x1v080ec1r60r30c1g60r4"
	refused := approval.Object{"id": id, "version": int64(2), "status": "refused", "runner_id": runner, "refusal": "continue_other_target"}
	out := projectActionStatus(id, refused, approval.Origin{})
	if out["status"] != "refused" || out["refusal"] != "continue_other_target" || out["message"] == nil || out["runner_id"] != runner {
		t.Fatalf("refused run projection: %v", out)
	}
	if !actProposalEnded(out) {
		t.Fatal("a refused run did not end act wait --until ended")
	}
	refused["refusal"] = "HOSTILE TEXT"
	if out := projectActionStatus(id, refused, approval.Origin{}); out["refusal"] != nil || out["status"] != "refused" {
		t.Fatalf("passed through an unrecognized refusal: %v", out)
	}
	for _, status := range []string{"pending", "approved"} {
		queued := approval.Object{"id": id, "version": int64(2), "status": status, "runner_id": runner, "waiting_on": "checkout", "checkout_holder": holder}
		out := projectActionStatus(id, queued, approval.Origin{})
		if out["waiting_on"] != "checkout" || out["checkout_holder"] != holder || actProposalEnded(out) {
			t.Fatalf("queued run projection: %v", out)
		}
		queued["checkout_holder"] = "HOSTILE TEXT"
		if out := projectActionStatus(id, queued, approval.Origin{}); out["checkout_holder"] != nil || out["waiting_on"] != "checkout" {
			t.Fatalf("passed through an unrecognized holder: %v", out)
		}
	}
	expired := approval.Object{"id": id, "version": int64(3), "status": "expired", "runner_id": runner, "reason": approval.StartWindowPassed}
	out = projectActionStatus(id, expired, approval.Origin{})
	if out["reason"] != approval.StartWindowPassed || out["message"] == nil || !actProposalEnded(out) {
		t.Fatalf("expired queued approval projection: %v", out)
	}
}

func TestActStatusShowsRetiredMerge(t *testing.T) {
	const repo = "fixture/project"
	dir, j, _ := actFixture(t, actsocket.Options{Enabled: []approval.Action{approval.Merge}})
	for i, terminal := range []string{approval.MergeMergedOtherwise, approval.MergeClosed} {
		number := int64(i + 1)
		p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: approval.Object{
			"repo": repo, "number": number, "head": strings.Repeat("a", 40), "base": "main", "method": "squash",
		}}, approval.PeerLabel{}, signalSetupTime)
		must(t, err)
		must(t, j.RetirePendingMerges(repo, number, terminal, signalSetupTime, signalSetupTime))
		got := socketStatus(t, dir, p.ID)
		if got["status"] != terminal || got["version"] != p.Version+1 || got["waiting_on"] != nil || got["review_url"] != nil {
			t.Fatalf("retired status: %v", got)
		}
	}
}

func TestActStatusHubSpotDraft(t *testing.T) {
	const id = "apr_01m7wyd4m0f858m2ga1850m2ga"
	link := "https://app-eu1.hubspot.com/email/123/edit/84/content"
	for _, status := range []string{"executed", approval.HubSpotPartial} {
		in := approval.Object{"id": id, "version": int64(3), "status": status, "type": string(approval.HubSpotDraft),
			"native": "hubspot:email:84", "draft_id": "84", "portal": int64(123), "draft_url": link}
		out := projectActionStatus(id, in, approval.Origin{})
		if out["status"] != status || out["draft_id"] != "84" || out["draft_url"] != link || (out["message"] != nil) != (status == approval.HubSpotPartial) {
			t.Fatalf("%s: %v", status, out)
		}
		in["draft_url"] = "https://hostile.example/email/123/edit/84/content"
		if out := projectActionStatus(id, in, approval.Origin{}); out["error"] != "unavailable" {
			t.Fatalf("%s: passed through an unverified draft link: %v", status, out)
		}
	}
}
