package actionexec

import (
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/rules"
)

func TestRulesDiffPlainWords(t *testing.T) {
	parse := func(s string) *rules.File {
		t.Helper()
		f, err := rules.Parse([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	old := parse(`rules:
  - {name: reviews, match: {source: github}, tier: never}
  - {name: meetings, match: {source: calendar, addressed: true}, tier: send, fields: [title], seal: owner}
`)
	next := parse(`rules:
  - {name: meetings, match: {source: calendar, addressed: true}, tier: send, fields: [title, body], seal: owner+agents}
  - {name: reviews, match: {source: github}, tier: send, fields: [url], ask: me, priority: high}
`)
	before, err := approval.ParseRulesPrivate(`{"labels":["synthetic-private"],"words":[{"exact":"TEST"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	after, err := approval.ParseRulesPrivate(`{"senders":["example.test"],"words":[{"exact":"TEST"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	diff := describeRulesChange(old, next, before, after)
	got := strings.Join(diff.Changes, "\n") + "\nWarnings:\n" + strings.Join(diff.Widens, "\n") + "\n"
	want := `"meetings" changes protection from sealed for you only to sealed for you and your agents.
"reviews" changes from never send to send automatically.
"reviews" will send. Protection: unsealed. Fields: url. State fields: none listed.
"reviews" asks you for attention at high priority.
Private list: added 1 (senders).
Warnings:
"meetings" lowers protection from sealed for you only to sealed for you and your agents.
"meetings" adds the full text (body).
"meetings" adds fields: body.
"reviews" changes from never send to send automatically.
"reviews" adds fields: url.
Rule order changed. The first matching rule wins.
Private list: removed 1 (labels). Matching items may no longer be limited to you.
`
	if got != want {
		t.Fatalf("plain diff:\n%s\nwant:\n%s", got, want)
	}
}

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
