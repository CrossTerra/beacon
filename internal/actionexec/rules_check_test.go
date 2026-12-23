package actionexec

import (
	"testing"

	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/seal"
)

func TestRulesRespectBodyAndSourceChecks(t *testing.T) {
	c := &config.Config{Path: localstate.PairedCollectorPath(t.TempDir()), Sources: []config.Source{{Kind: "gmail", Name: "work-mail"}}}
	for _, tc := range []struct{ suffix, code string }{
		{"fields: [body]", "rules_invalid"},
		{"fields: [body], seal: owner+agents", "gmail_headers_only"},
		{"fields: [not_a_field], seal: owner", "rules_invalid"},
		{"fields: [subject], seal: owner", ""},
	} {
		f, err := rules.Parse([]byte("rules:\n  - {name: mail, match: {source: work-mail}, tier: send, " + tc.suffix + "}\n"))
		if err != nil {
			t.Fatal(err)
		}
		err = checkProposedRules(c, f)
		if tc.code == "" && err != nil || tc.code != "" && (err == nil || err.Error() != tc.code) {
			t.Errorf("%s: got %v, want %s", tc.suffix, err, tc.code)
		}
	}
}

func TestRulesRequireGmailConsentAndProposedPrivateList(t *testing.T) {
	const rule = "rules:\n  - {name: mail, match: {source: work-mail}, tier: send, fields: [body], seal: owner+agents}\n"
	f, err := rules.Parse([]byte(rule))
	if err != nil {
		t.Fatal(err)
	}
	c := &config.Config{Path: localstate.PairedCollectorPath(t.TempDir()), Sources: []config.Source{{Kind: "gmail", Name: "work-mail"}}}
	c.Seal.Owner = seal.OwnerList{Labels: []string{"private"}}
	if err := checkProposedRules(c, f); rulesRefusalCode(err) != "gmail_headers_only" {
		t.Fatalf("a private list must not substitute for consent: %v", err)
	}
	c.Sources[0].EmailText = true
	if err := checkProposedRules(c, f); err != nil {
		t.Fatalf("sealed Gmail text with consent and private list was refused: %v", err)
	}
	c.Seal.Owner = seal.OwnerList{}
	if err := checkProposedRules(c, f); rulesRefusalCode(err) != "private_list_invalid" {
		t.Fatalf("consent must not allow an empty proposed private list: %v", err)
	}
}
