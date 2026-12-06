package jira

import (
	"errors"
	"testing"

	"github.com/CrossTerra/beacon/internal/source"
)

func TestScopeAllowsOnlyNumericStatusIDsOnConfiguredHost(t *testing.T) {
	s, err := newScope("acme.atlassian.net", []string{"ENG"})
	if err != nil {
		t.Fatal(err)
	}
	const base = "https://acme.atlassian.net/rest/api/3/status/"
	for _, raw := range []string{base + "101", base + "101/"} {
		if err := s.allow(raw); err != nil {
			t.Errorf("scoped status URL %q refused: %v", raw, err)
		}
	}
	for _, raw := range []string{base + "0", base + "01", base + "../x", base + "101?expand=all", base + "101?", "https://other.atlassian.net/rest/api/3/status/101"} {
		if err := s.allow(raw); !errors.Is(err, source.ErrScope) {
			t.Errorf("status URL %q: want scope refusal, got %v", raw, err)
		}
	}
}
