package rules

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/seal"
)

func TestRulesDiffPlainWords(t *testing.T) {
	parse := func(s string) *File {
		t.Helper()
		f, err := Parse([]byte(s))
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
	before := seal.OwnerList{Labels: []string{"synthetic-private"}, Words: []seal.Word{{Text: "TEST", Exact: true}}}
	after := seal.OwnerList{Senders: []string{"example.test"}, Words: []seal.Word{{Text: "TEST", Exact: true}}}
	diff := Describe(old, next, before, after)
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
"reviews" asks you for attention, which also sends the item's due date and priority.
Rule order changed. The first matching rule wins.
Private list: removed 1 (labels). Matching items may no longer be limited to you.
`
	if got != want {
		t.Fatalf("plain diff:\n%s\nwant:\n%s", got, want)
	}
}

func TestRulesDiffNamesAllOutgoingFieldsWhenSendingStarts(t *testing.T) {
	const outgoing = `, fields: [subject, body], state: [unread], seal: owner+agents, plain: [subject]`
	file := func(t *testing.T, tier, fields string) *File {
		t.Helper()
		f, err := Parse([]byte("rules:\n  - {name: mail, match: {source: gmail}, tier: " + tier + fields + "}\n"))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	for _, tc := range []struct{ tier, fields string }{{"never", ""}, {"hold", outgoing}} {
		t.Run(tc.tier, func(t *testing.T) {
			diff := Describe(file(t, tc.tier, tc.fields), file(t, "send", outgoing), seal.OwnerList{}, seal.OwnerList{})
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
	parse := func(option string) *File {
		t.Helper()
		file, err := Parse([]byte("rules:\n  - {name: reviews, match: {source: github}, tier: send, ask: me" + option + "}\n"))
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	off, on := parse(""), parse(", close_when_resolved: true")
	for _, tc := range []struct {
		before, after *File
		want          string
	}{
		{off, on, `"reviews" lets Beacon close its own requests when the source resolves them.`},
		{on, off, `"reviews" no longer lets Beacon close its requests based on source resolution.`},
	} {
		diff := Describe(tc.before, tc.after, seal.OwnerList{}, seal.OwnerList{})
		if !slices.Equal(diff.Changes, []string{tc.want}) || len(diff.Widens) != 0 {
			t.Fatalf("rule review = %+v, want %q and no widening warning", diff, tc.want)
		}
	}
}

// beacon rules apply applies from a terminal only changes Describe reports no widening for, so every field that can
// change what is sent must be compared there. A new field fails this test until Describe handles it.
func TestDescribeCoversEveryPolicyField(t *testing.T) {
	for _, tc := range []struct {
		typ    reflect.Type
		fields string
	}{
		{reflect.TypeFor[File](), "Rules"},
		{reflect.TypeFor[Rule](), "Name Match Tier Fields State Ask Priority CloseByOthers CloseWhenResolved Seal Plain Index Line"},
		{reflect.TypeFor[Match](), "Source Type Actor Own Addressed Fields"},
		{reflect.TypeFor[Matcher](), "Kind Pattern re"},
		{reflect.TypeFor[seal.OwnerList](), "Words Senders Labels"},
		{reflect.TypeFor[seal.Word](), "Text Exact re"},
	} {
		var names []string
		for i := range tc.typ.NumField() {
			names = append(names, tc.typ.Field(i).Name)
		}
		if got := strings.Join(names, " "); got != tc.fields {
			t.Errorf("%s has fields %q; classify the new ones in Describe, then update this test", tc.typ, got)
		}
	}
}

func TestDescribeWidening(t *testing.T) {
	const base = `rules:
  - {name: mail, match: {source: gmail, fields: {label: {glob: "Work*"}}}, tier: send, fields: [subject], seal: owner}
  - {name: quiet, match: {source: github}, tier: hold, fields: [title]}
`
	list := seal.OwnerList{Words: []seal.Word{{Text: "salary"}}, Senders: []string{"example.com"}, Labels: []string{"HR"}}
	parse := func(s string) *File {
		t.Helper()
		f, err := Parse([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	old := parse(base)
	for _, tc := range []struct {
		name, rules string
		list        seal.OwnerList
		widens      bool
	}{
		{"send to hold", strings.Replace(base, "tier: send", "tier: hold", 1), list, false},
		{"hold to never", strings.Replace(base, "tier: hold, fields: [title]", "tier: never", 1), list, false},
		{"field removed", strings.Replace(base, "fields: [title]", "fields: []", 1), list, false},
		{"seal raised", strings.Replace(base, "tier: hold, fields: [title]", "tier: hold, fields: [title], seal: owner", 1), list, false},
		{"never rule added first", "rules:\n  - {name: stop, match: {}, tier: never}\n" + strings.TrimPrefix(base, "rules:\n"), list, false},
		{"private entry added", base, seal.OwnerList{Words: append(slices.Clone(list.Words), seal.Word{Text: "bonus"}), Senders: list.Senders, Labels: list.Labels}, false},
		{"hold to send", strings.Replace(base, "tier: hold", "tier: send", 1), list, true},
		{"rules removed for a never rule", "rules:\n  - {name: stop, match: {}, tier: never}\n", list, true}, // a later rule may match
		{"rule removed", "rules:\n" + strings.SplitAfter(base, "\n")[1], list, true},
		{"match changed", strings.Replace(base, `"Work*"`, `"*"`, 1), list, true},
		{"match kind changed", strings.Replace(base, `{glob: "Work*"}`, `{regex: "Work.*"}`, 1), list, true},
		{"field added", strings.Replace(base, "fields: [subject]", "fields: [subject, body]", 1), list, true},
		{"state added", strings.Replace(base, "fields: [title]}", "fields: [title], state: [labels]}", 1), list, true},
		{"plain added", strings.Replace(base, "seal: owner}", "seal: owner, plain: [subject]}", 1), list, true},
		{"seal lowered", strings.Replace(base, "seal: owner}", "seal: owner+agents}", 1), list, true},
		{"order changed", "rules:\n" + strings.SplitAfter(base, "\n")[2] + strings.SplitAfter(base, "\n")[1], list, true},
		{"ask added", strings.Replace(base, "seal: owner}", "seal: owner, ask: me}", 1), list, true},
		{"word removed", base, seal.OwnerList{Senders: list.Senders, Labels: list.Labels}, true},
		{"word made exact", base, seal.OwnerList{Words: []seal.Word{{Text: "salary", Exact: true}}, Senders: list.Senders, Labels: list.Labels}, true},
		{"sender removed", base, seal.OwnerList{Words: list.Words, Labels: list.Labels}, true},
		{"label removed", base, seal.OwnerList{Words: list.Words, Senders: list.Senders}, true},
	} {
		diff := Describe(old, parse(tc.rules), list, tc.list)
		if tc.name == "hold to never" {
			// The reverse widens.
			if back := Describe(parse(tc.rules), old, list, list); len(back.Widens) == 0 {
				t.Errorf("never to hold: no widening warning")
			}
		}
		if widens := len(diff.Widens) > 0; widens != tc.widens {
			t.Errorf("%s: widens = %v (%v), want %v", tc.name, widens, diff.Widens, tc.widens)
		}
	}
}
