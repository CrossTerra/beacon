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
