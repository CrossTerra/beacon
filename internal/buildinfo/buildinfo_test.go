package buildinfo

import (
	"regexp"
	"strings"
	"testing"
)

func TestSignalUserAgent(t *testing.T) {
	accepted := regexp.MustCompile(`^beacon-[a-z]+/[\w.+-]{1,40} \([0-9a-f]{7,40}(\+modified)?; contracts/\d{1,3}\)$`)
	for _, role := range []Role{Collector, Assistant, App, Reader, Pairing} {
		if got := UserAgent(role); !accepted.MatchString(got) {
			t.Errorf("Signal would reject %q", got)
		}
	}
	if got := agent(Assistant, reported("v0.1.0-pilot.8", "abcdef123456+modified")); got != "beacon-mcp/v0.1.0-pilot.8 (abcdef123456+modified; contracts/1)" {
		t.Fatalf("build facts changed: %q", got)
	}
	for _, bad := range []string{"/Users/fixture", "fixture@example.invalid", "a\r\nb", strings.Repeat("a", 41), ""} {
		if got := agent(App, reported(bad, bad)); got != "beacon-app/dev (0000000; contracts/1)" {
			t.Errorf("unsafe build metadata escaped: %q", got)
		}
	}
}
