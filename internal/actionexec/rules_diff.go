package actionexec

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/seal"
)

// Compare policy by rule name and order, not YAML formatting. These are warnings
// about possible widening, not a claim to have tested what real items match.
func describeRulesChange(old, next *rules.File, before, after seal.OwnerList) (diff approval.RulesReview) {
	change := func(format string, args ...any) { diff.Changes = append(diff.Changes, fmt.Sprintf(format, args...)) }
	widen := func(format string, args ...any) { diff.Widens = append(diff.Widens, fmt.Sprintf(format, args...)) }
	prior, upcoming := map[string]*rules.Rule{}, map[string]*rules.Rule{}
	for _, r := range old.Rules {
		prior[r.Name] = r
	}
	for _, r := range next.Rules {
		upcoming[r.Name] = r
	}
	var oldOrder, newOrder []string
	for _, r := range old.Rules {
		if upcoming[r.Name] == nil {
			change("Removed %q (used to %s when %s).", r.Name, ruleTier(r.Tier), ruleMatch(r.Match))
			widen("Removing %q may let a later rule match.", r.Name)
		} else {
			oldOrder = append(oldOrder, r.Name)
		}
	}
	for _, r := range next.Rules {
		prev := prior[r.Name]
		if prev == nil {
			change("Added %q at position %d: %s when %s.", r.Name, r.Index, ruleTier(r.Tier), ruleMatch(r.Match))
			if r.Tier != rules.Never {
				if r.Tier != rules.Send {
					change("%q uses %s protection.", r.Name, ruleSeal(r.Seal))
				}
				widen("New rule %q can %s.", r.Name, ruleTier(r.Tier))
			}
			prev = &rules.Rule{Tier: rules.Never, Seal: r.Seal}
		} else {
			newOrder = append(newOrder, r.Name)
			from, to := ruleMatch(prev.Match), ruleMatch(r.Match)
			if from != to {
				change("%q now matches when %s (was: %s).", r.Name, to, from)
				widen("Changing which items match %q may change what is sent.", r.Name)
			}
			if prev.Tier != r.Tier {
				change("%q changes from %s to %s.", r.Name, ruleTier(prev.Tier), ruleTier(r.Tier))
				if r.Tier == rules.Send || prev.Tier == rules.Never && r.Tier == rules.Hold {
					widen("%q changes from %s to %s.", r.Name, ruleTier(prev.Tier), ruleTier(r.Tier))
				}
			}
		}
		if prev.Tier != rules.Send && r.Tier == rules.Send {
			widen("%q will send. Protection: %s. Fields: %s. State fields: %s.", r.Name, ruleSeal(r.Seal), fieldList(r.Fields), fieldList(r.State))
			if len(r.Plain) != 0 {
				widen("%q leaves these fields unsealed: %s.", r.Name, fieldList(r.Plain))
			}
		}
		if prev.Tier != rules.Never && r.Tier != rules.Never && prev.Seal != r.Seal {
			change("%q changes protection from %s to %s.", r.Name, ruleSeal(prev.Seal), ruleSeal(r.Seal))
			if seal.Level(r.Seal).Rank() < seal.Level(prev.Seal).Rank() {
				widen("%q lowers protection from %s to %s.", r.Name, ruleSeal(prev.Seal), ruleSeal(r.Seal))
			}
		}
		for _, part := range []struct {
			label     string
			old, next []string
		}{
			{"fields", prev.Fields, r.Fields}, {"state fields", prev.State, r.State}, {"fields left unsealed", prev.Plain, r.Plain},
		} {
			if added := addedEntries(part.old, part.next); len(added) > 0 {
				if slices.Contains(added, rules.FieldBody) && part.label == "fields" {
					widen("%q adds the full text (body).", r.Name)
				}
				widen("%q adds %s: %s.", r.Name, part.label, strings.Join(added, ", "))
			}
			if removed := addedEntries(part.next, part.old); len(removed) > 0 {
				change("%q removes %s: %s.", r.Name, part.label, strings.Join(removed, ", "))
			}
		}
		if prev.Ask != r.Ask || prev.Priority != r.Priority {
			if r.Ask == "" {
				change("%q no longer asks you for attention.", r.Name)
			} else if r.Priority == "" {
				change("%q asks you for attention using the default priority.", r.Name)
			} else {
				change("%q asks you for attention at %s priority.", r.Name, r.Priority)
			}
		}
		if prev.CloseByOthers != r.CloseByOthers {
			if r.CloseByOthers {
				change("%q lets other people's actions close your open requests.", r.Name)
			} else {
				change("%q no longer lets other people's actions close your open requests.", r.Name)
			}
		}
		if prev.CloseWhenResolved != r.CloseWhenResolved {
			if r.CloseWhenResolved {
				change("%q lets Beacon close its own requests when the source resolves them.", r.Name)
			} else {
				change("%q no longer lets Beacon close its requests based on source resolution.", r.Name)
			}
		}
	}
	if !slices.Equal(oldOrder, newOrder) {
		widen("Rule order changed. The first matching rule wins.")
	}
	for _, part := range []struct {
		label, entry string
		old, next    []string
	}{
		{"words", "word", privateWords(before.Words), privateWords(after.Words)},
		{"senders", "sender", before.Senders, after.Senders}, {"labels", "label", before.Labels, after.Labels},
	} {
		if entries := addedEntries(part.old, part.next); len(entries) != 0 {
			n := len(entries)
			change("Private list: added %d (%s).", n, part.label)
			for _, entry := range entries {
				diff.PrivateChanges = append(diff.PrivateChanges, fmt.Sprintf("Add %s: %s", part.entry, privateEntryDisplay(part.entry, entry)))
			}
		}
		if entries := addedEntries(part.next, part.old); len(entries) != 0 {
			n := len(entries)
			widen("Private list: removed %d (%s). Matching items may no longer be limited to you.", n, part.label)
			for _, entry := range entries {
				diff.PrivateChanges = append(diff.PrivateChanges, fmt.Sprintf("Remove %s: %s", part.entry, privateEntryDisplay(part.entry, entry)))
			}
		}
	}
	return diff
}

// Call after adding any proposal-specific summary, so an intentionally
// redacted diff is not mistaken for an unchanged policy.
func addUnchangedRulesSummary(diff *approval.RulesReview) {
	if len(diff.Changes) == 0 && len(diff.Widens) == 0 {
		diff.Changes = []string{"No change to what the rules match, send or protect was detected."}
	}
}

func addedEntries(old, next []string) []string {
	var out []string
	for _, v := range next {
		if !slices.Contains(old, v) && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func fieldList(fields []string) string {
	if len(fields) == 0 {
		return "none listed"
	}
	return strings.Join(fields, ", ")
}

func privateWords(words []seal.Word) []string {
	var out []string
	for _, w := range words {
		mode := "case-insensitive"
		if w.Exact {
			mode = "exact"
		}
		out = append(out, fmt.Sprintf("%s %q", mode, w.Text))
	}
	return out
}

func privateEntryDisplay(kind, entry string) string {
	if kind == "word" {
		return entry // already includes the match mode and quoted text
	}
	return fmt.Sprintf("%q", entry)
}

func ruleTier(t rules.Tier) string {
	switch t {
	case rules.Send:
		return "send automatically"
	case rules.Hold:
		return "hold for review"
	default:
		return "never send"
	}
}

func ruleSeal(s string) string {
	switch seal.Level(s) {
	case seal.Owner:
		return "sealed for you only"
	case seal.Agents:
		return "sealed for you and your agents"
	default:
		return "unsealed"
	}
}

func ruleMatch(m rules.Match) string {
	var parts []string
	appendMatch := func(label string, value *rules.Matcher) {
		if value != nil {
			op := "is"
			switch value.Kind {
			case rules.Glob:
				op = "matches wildcard"
			case rules.Regex:
				op = "matches expression"
			}
			parts = append(parts, fmt.Sprintf("%s %s %q", label, op, value.Pattern))
		}
	}
	appendMatch("source", m.Source)
	appendMatch("item type", m.Type)
	appendMatch("actor", m.Actor)
	if m.Own != nil {
		if *m.Own {
			parts = append(parts, "you caused it")
		} else {
			parts = append(parts, "you did not cause it")
		}
	}
	if m.Addressed != nil {
		if *m.Addressed {
			parts = append(parts, "you are addressed")
		} else {
			parts = append(parts, "you are not addressed")
		}
	}
	for _, k := range slices.Sorted(maps.Keys(m.Fields)) {
		appendMatch(fmt.Sprintf("field %q", k), m.Fields[k])
	}
	if len(parts) == 0 {
		return "anything matches"
	}
	return strings.Join(parts, " and ")
}
