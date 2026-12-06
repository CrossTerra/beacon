package rules

import (
	"strings"
	"testing"
)

func TestCloseWhenResolvedNeedsPlainSendAsk(t *testing.T) {
	const prefix = "rules:\n  - name: watched\n    match: {source: github}\n    close_when_resolved: true\n"
	for _, bad := range []string{
		"    tier: never\n", "    tier: hold\n    ask: me\n", "    tier: send\n", "    tier: send\n    ask: me\n    seal: owner\n",
	} {
		if _, err := Parse([]byte(prefix + bad)); err == nil || !strings.Contains(err.Error(), "close_when_resolved") {
			t.Fatalf("invalid option combination accepted: %q (%v)", bad, err)
		}
	}
	f, err := Parse([]byte(prefix + "    tier: send\n    ask: me\n"))
	if err != nil || !f.Rules[0].CloseWhenResolved {
		t.Fatalf("opt-in not parsed: %v %v", f, err)
	}
}
