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
  identities: {hubspot: 'hubspot:owner:42'}
rules: rules.yaml
state: state
mode: dry-run
sources:
  - kind: hubspot
    name: hubspot
    portal: 123
    account: Owner@example.test
    objects: [deals, tickets, notes, marketing_emails]
    properties: [{object: contacts, name: lifecycle_step}, {object: companies, name: agreement_end}]
    upcoming_days: 366
`
	cfg, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Sources[0]
	if s.Portal != "123" || len(s.Objects) != 4 || cfg.SourceInterval(s) != 120*time.Second ||
		len(s.Properties) != 2 || s.Properties[1] != (HubSpotProperty{Object: "companies", Name: "agreement_end"}) || s.UpcomingDays != 366 {
		t.Fatal("source config or interval was not applied")
	}
	for _, tc := range []struct{ old, new string }{
		{"portal: 123", "portal: 12-3"}, {"portal: 123", "portal: 0"},
		{"Owner@example.test", "Owner"}, {"Owner@example.test", "Owner <owner@example.test>"},
		{"deals, tickets, notes, marketing_emails", "deals, calls"}, {"deals, tickets, notes, marketing_emails", "notes, notes"},
		{"deals, tickets, notes, marketing_emails", ""}, {"hubspot:owner:42", "hubspot:user:42"},
		{"name: hubspot", "name: other"},
		{"kind: hubspot", "kind: jira"}, {"portal: 123", "portal: 123\n    host: example.test"},
		{"object: contacts", "object: deals"}, {"name: lifecycle_step", "name: Lifecycle_Step"},
		{"name: lifecycle_step", "name: ../../email"}, {"name: lifecycle_step", "name: " + strings.Repeat("a", 101)},
		{"object: companies, name: agreement_end", "object: contacts, name: lifecycle_step"},
		{"upcoming_days: 366", "upcoming_days: 367"}, {"upcoming_days: 366", "upcoming_days: -1"},
	} {
		if _, err := Parse([]byte(strings.Replace(text, tc.old, tc.new, 1))); err == nil {
			t.Errorf("accepted invalid %s", tc.new)
		}
	}
	if err := ValidateHubSpot("123", "owner@example.test", nil, make([]HubSpotProperty, 11), 0); err == nil || !strings.Contains(err.Error(), "at most 10") {
		t.Fatalf("property limit: %v", err)
	}
}
