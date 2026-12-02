package actionexec

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/seal"
)

// RulesPolicy supplies a local socket view without private-list data and materializes
// edits for local journaling. Neither operation approves or publishes rules.
type RulesPolicy interface {
	Show(context.Context) (approval.Object, error)
	PrepareProposal(context.Context, approval.Object) (params approval.Object, summary, widens []string, err error)
}

var _ RulesPolicy = (*rulesHandler)(nil)

// Show describes the authenticated files, not the collector's in-memory state.
// Never return bytes that failed pin verification, or try to repair them here.
func (h *rulesHandler) Show(ctx context.Context) (approval.Object, error) {
	if !h.resolve.TryLock() {
		return nil, approval.Refusal{Code: "busy"}
	}
	defer h.resolve.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, body, err := h.load()
	if err != nil {
		if rulesRefusalCode(err) == "rules_changed" {
			return approval.Object{"pin_status": "mismatch", "summary": "Beacon could not match the rules file to the approved pin. No unverified policy is shown."}, nil
		}
		return nil, err
	}
	file, err := rules.Parse(body)
	if err != nil || !utf8.Valid(body) {
		return nil, approval.Refusal{Code: "collector_unavailable", Detail: "Beacon could not read the current sending rules."}
	}
	base, err := RulesBase(body, c.Seal.Owner)
	if err != nil {
		return nil, err
	}
	pin := "matches"
	if c.RulesSHA256 == "" {
		pin = "unpinned"
	}
	emailText := slices.ContainsFunc(c.Sources, func(s config.Source) bool { return s.Kind == "gmail" && s.EmailText })
	return approval.Object{"rules_yaml": string(body), "base": h.publicBase(base), "pin_status": pin,
		"summary": summarizeRules(file), "email_text_on": emailText}, nil
}

// Do not expose the unkeyed journal base: with the YAML it
// could verify guesses about private entries offline. Refresh show on restart.
func (h *rulesHandler) publicBase(base string) string {
	m := hmac.New(sha256.New, h.mcpBaseKey[:])
	m.Write([]byte(base))
	return hex.EncodeToString(m.Sum(nil))
}

func summarizeRules(file *rules.File) string {
	var summary strings.Builder
	summary.WriteString("The first matching rule wins. Unmatched items and items under a never-send rule are not sent. Held items stay on this machine until approved. Only the listed fields and Beacon's event envelope can go to Signal. The private list is checked here and can raise protection or hold an item; the list and what matched it are not sent to Signal. Paired Gmail reads headers by default. Email text requires terminal opt-in, a sealed body rule and a nonempty private list.")
	for _, r := range file.Rules {
		fmt.Fprintf(&summary, "\n%q: %s", r.Name, ruleTier(r.Tier))
		if r.Tier != rules.Never {
			fmt.Fprintf(&summary, "; %s", ruleSeal(r.Seal))
			if len(r.Fields) != 0 {
				fmt.Fprintf(&summary, "; fields: %s", strings.Join(r.Fields, ", "))
			}
			if len(r.State) != 0 {
				fmt.Fprintf(&summary, "; state fields: %s", strings.Join(r.State, ", "))
			}
			if len(r.Plain) != 0 {
				fmt.Fprintf(&summary, "; left unsealed: %s", strings.Join(r.Plain, ", "))
			}
		}
		fmt.Fprintf(&summary, ". Matches when %s.", ruleMatch(r.Match))
	}
	return summary.String()
}

func (h *rulesHandler) PrepareProposal(ctx context.Context, edit approval.Object) (params approval.Object, summary, widens []string, err error) {
	if !h.resolve.TryLock() {
		return nil, nil, nil, approval.Refusal{Code: "busy"}
	}
	defer h.resolve.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	c, current, err := h.load()
	if err != nil {
		return nil, nil, nil, err
	}
	base, err := RulesBase(current, c.Seal.Owner)
	if err != nil {
		return nil, nil, nil, err
	}
	offered, _ := edit["base"].(string)
	if !hmac.Equal([]byte(h.publicBase(base)), []byte(offered)) {
		return nil, nil, nil, approval.Refusal{Code: "base_changed", Detail: "Start a new proposal from the current policy returned by beacon_rules_show."}
	}
	before, err := rules.Parse(current)
	if err != nil || !utf8.Valid(current) {
		return nil, nil, nil, approval.Refusal{Code: "collector_unavailable"}
	}
	body := string(current)
	if replacement, ok := edit["rules_yaml"].(string); ok {
		body = replacement
	}
	add, addOK := privateEdit(edit["private_add"])
	remove, removeOK := privateEdit(edit["private_remove"])
	if !addOK || !removeOK || add.Empty() && remove.Empty() && edit["rules_yaml"] == nil {
		return nil, nil, nil, approval.Refusal{Code: "private_list_invalid", Detail: "Supply specific private entries to add or remove, or a rules replacement."}
	}
	// Bound the materialized journal parameter without using deduplication or
	// removals to make space. Separate JSON encodings bound the combined size.
	currentPrivate, err := approval.RulesPrivateJSON(c.Seal.Owner)
	if err != nil {
		return nil, nil, nil, err
	}
	additionBytes := 0
	if !add.Empty() {
		additions, err := approval.RulesPrivateJSON(add)
		if err != nil {
			return nil, nil, nil, err
		}
		additionBytes = len(additions)
	}
	if len(currentPrivate)+additionBytes > 8_000 {
		return nil, nil, nil, approval.Refusal{Code: "private_list_invalid", Detail: "The current private list plus all requested additions must fit within 8,000 bytes of JSON before removals or deduplication."}
	}
	// Intake checks only public rule properties and saved consent. In particular,
	// never check whether the edits would empty the list until owner review.
	next, err := rules.Parse([]byte(body))
	if err != nil {
		return nil, nil, nil, approval.Refusal{Code: "rules_invalid", Detail: "Beacon could not parse the proposed rules YAML."}
	}
	if err := checkRulesForSources(c, next); err != nil {
		return nil, nil, nil, err
	}
	if err := gmailRulesRefusal(localstate.CheckPairedGmailConsent(c, next)); err != nil {
		return nil, nil, nil, err
	}
	list := seal.OwnerList{
		Words:   editEntries(c.Seal.Owner.Words, add.Words, remove.Words, func(a, b seal.Word) bool { return a.Text == b.Text && a.Exact == b.Exact }),
		Senders: editEntries(c.Seal.Owner.Senders, add.Senders, remove.Senders, func(a, b string) bool { return a == b }),
		Labels:  editEntries(c.Seal.Owner.Labels, add.Labels, remove.Labels, func(a, b string) bool { return a == b }),
	}
	private, err := approval.RulesPrivateJSON(list)
	if err != nil {
		return nil, nil, nil, err
	}
	params = approval.Object{"base": base, "rules": body, "private": string(private)}
	// Do not disclose which entries existed, including via a no-op refusal
	// or private diff counts. Only the owner review sees what actually changed.
	diff := describeRulesChange(before, next, seal.OwnerList{}, seal.OwnerList{})
	if !add.Empty() || !remove.Empty() {
		diff.Changes = append(diff.Changes, "Private-list edits were requested and may change protection. Check the exact changes in Beacon review.")
	}
	if !remove.Empty() {
		diff.Widens = append(diff.Widens, "Removing private entries may reduce protection for matching items.")
	}
	addUnchangedRulesSummary(&diff)
	return params, diff.Changes, diff.Widens, nil
}

func privateEdit(value any) (seal.OwnerList, bool) {
	if value == nil {
		return seal.OwnerList{}, true
	}
	o, ok := value.(approval.Object)
	if !ok {
		return seal.OwnerList{}, false
	}
	b, err := approval.Canonical(o)
	if err != nil || len(b) > 8_000 {
		return seal.OwnerList{}, false
	}
	list, err := approval.ParseRulesPrivate(string(b))
	return list, err == nil
}

// Preserve untouched entries and order; adding an existing entry and removing
// an absent one do nothing. An entry in both edits ends up present.
func editEntries[T any](current, add, remove []T, equal func(T, T) bool) []T {
	contains := func(list []T, v T) bool {
		return slices.ContainsFunc(list, func(other T) bool { return equal(v, other) })
	}
	next := make([]T, 0, len(current)+len(add))
	for _, v := range current {
		if !contains(remove, v) || contains(add, v) {
			next = append(next, v)
		}
	}
	for _, v := range add {
		if !contains(next, v) {
			next = append(next, v)
		}
	}
	return next
}
