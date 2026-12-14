package approval

import (
	"strings"
	"testing"
)

func TestReviewTimingKeepsOnlyFixedRulesRefusalCodes(t *testing.T) {
	_, timing := WithReviewTiming(t.Context())
	for _, code := range []string{"base_changed", "collector_unavailable", "gmail_headers_only", "no_rules_change", "private_list_invalid", "rules_changed", "rules_invalid", "rules_pending"} {
		timing.Refused(code)
		if !strings.HasSuffix(timing.Line(false), "outcome=refused code="+code) {
			t.Errorf("rules code %q was dropped", code)
		}
	}
	timing.Refused("rules_invalid: private fixture text")
	if !strings.HasSuffix(timing.Line(false), "outcome=refused code=") {
		t.Fatal("non-allowlisted detail entered the timing log")
	}
}

func TestReviewTimingIntakeAlwaysCarriesACode(t *testing.T) {
	_, timing := WithReviewTiming(t.Context())
	timing.IntakeRefused(PRCreate, "busy")
	if !strings.HasSuffix(timing.Line(false), " outcome=refused code=busy intake=github.pr.create") {
		t.Fatal(timing.Line(false))
	}
	timing.IntakeRefused(Action("fixture.action"), "unavailable: private fixture text")
	if !strings.HasSuffix(timing.Line(false), " outcome=refused code=other intake=github.pr.create") {
		t.Fatal("an unlisted code or action entered the timing log", timing.Line(false))
	}
}

func TestReviewTimingIntakeCancelledAndKey(t *testing.T) {
	_, timing := WithReviewTiming(t.Context())
	if timing.IntakeKey() != "" {
		t.Fatal("a review line has an intake key")
	}
	timing.IntakeCancelled(PRCreate)
	if !strings.HasSuffix(timing.Line(false), " outcome=cancelled code=cancelled intake=github.pr.create") || timing.IntakeKey() != "github.pr.create true cancelled" {
		t.Fatal(timing.Line(false), timing.IntakeKey())
	}
}

func TestReviewTimingKeepsOnlyFixedBugbotCodes(t *testing.T) {
	ctx, timing := WithReviewTiming(t.Context())
	RecordReviewBugbot(ctx, "write_token_check_runs", "nodes_refused")
	timing.Refused(BugbotResultNotReadable)
	if !strings.HasSuffix(timing.Line(false), " code="+BugbotResultNotReadable+" bugbot_evidence=write_token_check_runs rollup=nodes_refused") {
		t.Fatal("the Bugbot decision is missing", timing.Line(false))
	}
	RecordReviewBugbot(ctx, "rollup", "fixture text")
	RecordReviewBugbot(ctx, "fixture text", "complete")
	if !strings.HasSuffix(timing.Line(false), " bugbot_evidence=write_token_check_runs rollup=nodes_refused") {
		t.Fatal("a non-allowlisted code entered the timing log", timing.Line(false))
	}
	RecordReviewBugbot(t.Context(), "rollup", "complete") // no timing: ignored
	if _, other := WithReviewTiming(t.Context()); strings.Contains(other.Line(true), "bugbot_evidence=") {
		t.Fatal("a review without a when-ready merge logged a Bugbot decision")
	}
}
