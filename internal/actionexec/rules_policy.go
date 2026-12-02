package actionexec

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/rules"
)

// RulesPolicy supplies the local socket's read-only view and intake checks.
// Neither operation approves a proposal or publishes rules.
type RulesPolicy interface {
	Show(context.Context) (approval.Object, error)
	CheckProposal(context.Context, approval.Request) (*approval.RulesReview, error)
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
	private, err := approval.RulesPrivateJSON(c.Seal.Owner)
	if err != nil {
		return nil, err
	}
	list, err := approval.ParseObject(private)
	if err != nil {
		return nil, err
	}
	pin := "matches"
	if c.RulesSHA256 == "" {
		pin = "unpinned"
	}
	emailText := slices.ContainsFunc(c.Sources, func(s config.Source) bool { return s.Kind == "gmail" && s.EmailText })
	return approval.Object{"rules_yaml": string(body), "private": list, "base": base, "pin_status": pin,
		"summary": summarizeRules(file), "email_text_on": emailText}, nil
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

func (h *rulesHandler) CheckProposal(ctx context.Context, r approval.Request) (*approval.RulesReview, error) {
	resolved, err := h.Resolve(ctx, approval.Proposal{Request: r})
	return resolved.RulesReview, err
}
