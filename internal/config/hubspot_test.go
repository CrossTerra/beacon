package config

import (
	"strings"
	"testing"
	"time"
)

func TestHubSpotConfig(t *testing.T) {
	const text = `signal: {url: https://signal.example.test}
person:
  handle: '@person'
  identities: {crm: 'hubspot:owner:42'}
rules: rules.yaml
state: state
mode: dry-run
sources:
  - kind: hubspot
    name: crm
    portal: 123
    account: Owner@example.test
    objects: [deals, tickets, notes]
`
	cfg, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Sources[0]
	if s.Portal != "123" || len(s.Objects) != 3 || cfg.SourceInterval(s) != 120*time.Second {
		t.Fatal("source config or interval was not applied")
	}
	for _, tc := range []struct{ old, new string }{
		{"portal: 123", "portal: 12-3"}, {"portal: 123", "portal: 0"},
		{"Owner@example.test", "Owner"}, {"Owner@example.test", "Owner <owner@example.test>"},
		{"deals, tickets, notes", "deals, calls"}, {"deals, tickets, notes", "notes, notes"},
		{"deals, tickets, notes", ""}, {"hubspot:owner:42", "hubspot:user:42"},
		{"kind: hubspot", "kind: jira"}, {"portal: 123", "portal: 123\n    host: example.test"},
	} {
		if _, err := Parse([]byte(strings.Replace(text, tc.old, tc.new, 1))); err == nil {
			t.Errorf("accepted invalid %s", tc.new)
		}
	}
}
