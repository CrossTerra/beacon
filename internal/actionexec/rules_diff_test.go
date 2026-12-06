package actionexec

import (
	"slices"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/seal"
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
"reviews" asks you for attention at high priority.
Private list: added 1 (senders).
Warnings:
"meetings" lowers protection from sealed for you only to sealed for you and your agents.
"meetings" adds the full text (body).
"meetings" adds fields: body.
"reviews" changes from never send to send automatically.
"reviews" will send. Protection: unsealed. Fields: url. State fields: none listed.
"reviews" adds fields: url.
Rule order changed. The first matching rule wins.
Private list: removed 1 (labels). Matching items may no longer be limited to you.
`
	if got != want {
		t.Fatalf("plain diff:\n%s\nwant:\n%s", got, want)
	}
}

func TestRulesDiffNamesAllOutgoingFieldsWhenSendingStarts(t *testing.T) {
	const outgoing = `, fields: [subject, body], state: [unread], seal: owner+agents, plain: [subject]`
	file := func(t *testing.T, tier, fields string) *rules.File {
		t.Helper()
		f, err := rules.Parse([]byte("rules:\n  - {name: mail, match: {source: gmail}, tier: " + tier + fields + "}\n"))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	for _, tc := range []struct{ tier, fields string }{{"never", ""}, {"hold", outgoing}} {
		t.Run(tc.tier, func(t *testing.T) {
			diff := describeRulesChange(file(t, tc.tier, tc.fields), file(t, "send", outgoing), seal.OwnerList{}, seal.OwnerList{})
			for _, want := range []string{
				`"mail" will send. Protection: sealed for you and your agents. Fields: subject, body. State fields: unread.`,
				`"mail" leaves these fields unsealed: subject.`,
			} {
				if !slices.Contains(diff.Widens, want) {
					t.Errorf("missing widening warning %q: %v", want, diff.Widens)
				}
			}
		})
	}
}

func TestRulesDiffDescribesResolutionOptInAndOut(t *testing.T) {
	parse := func(option string) *rules.File {
		t.Helper()
		file, err := rules.Parse([]byte("rules:\n  - {name: reviews, match: {source: github}, tier: send, ask: me" + option + "}\n"))
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	off, on := parse(""), parse(", close_when_resolved: true")
	for _, tc := range []struct {
		before, after *rules.File
		want          string
	}{
		{off, on, `"reviews" lets Beacon close its own requests when the source resolves them.`},
		{on, off, `"reviews" no longer lets Beacon close its requests based on source resolution.`},
	} {
		diff := describeRulesChange(tc.before, tc.after, seal.OwnerList{}, seal.OwnerList{})
		if !slices.Equal(diff.Changes, []string{tc.want}) || len(diff.Widens) != 0 {
			t.Fatalf("rule review = %+v, want %q and no widening warning", diff, tc.want)
		}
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
