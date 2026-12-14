package review

import (
	"net/http"
	"slices"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

// loopModelChoice is one role's model select in a pending loop's freeze form.
type loopModelChoice struct {
	Role, Field string
	Options     []modelOption
}

type loopRole struct {
	Worktree, CreateAt, Model, OriginalModel string
}

type loopTemplate struct {
	Path, Text, LimitsRoutine string
	Placeholders              []string
}

// loopStatement is a loop statement laid out for review. With a frozen statement it shows the
// approved parameters and the bound limits texts.
type loopStatement struct {
	Target, Repo, Base, Branch, Checkout string
	PR                                   int64
	Create                               bool
	Title, Body                          string
	Builder, Reviewer                    loopRole
	Prompt                               loopTemplate
	Templates                            []loopTemplate
	ReviewRounds, GateRounds, Runs       int64
	Launches                             int64
	FixNits                              string
	BugbotWait                           int64
	MergeMode, MergeMethod               string
	Include                              bool
	Deadline                             string
	Delegation                           string
	Limits                               *approval.ReviewLoopLimits
}

func loopView(params approval.Object, f *approval.Frozen) *loopStatement {
	if f != nil {
		params = f.Params
	}
	str := func(o approval.Object, k string) string { s, _ := o[k].(string); return s }
	obj := func(k string) approval.Object { o, _ := params[k].(approval.Object); return o }
	num := func(o approval.Object, k string) int64 { n, _ := o[k].(int64); return n }
	caps, merge, create := obj("caps"), obj("merge"), obj("create")
	l := &loopStatement{Target: approval.ReviewLoopTarget(params), Repo: str(params, "repo"), Base: str(params, "base"),
		Branch: str(params, "branch"), Checkout: str(params, "checkout"), PR: num(params, "pr"), Create: create != nil,
		Title: str(create, "title"), Body: str(create, "body"),
		ReviewRounds: num(caps, "review_rounds"), GateRounds: num(caps, "gate_rounds"), Runs: num(caps, "runs"),
		Launches: approval.ReviewLoopLaunches(params), FixNits: str(params, "fix_nits"), BugbotWait: num(params, "bugbot_wait_minutes"),
		MergeMode: str(merge, "mode"), MergeMethod: str(merge, "method"), Include: str(merge, "mode") == "include",
		Deadline: str(params, "deadline")}
	if deadline, err := time.Parse(time.RFC3339Nano, l.Deadline); err == nil {
		l.Delegation = approval.ReviewLoopDelegation(params, deadline)
	}
	for _, role := range []struct {
		name string
		into *loopRole
	}{{"builder", &l.Builder}, {"reviewer", &l.Reviewer}} {
		name, createAt := approval.ReviewLoopWorktree(params, role.name)
		*role.into = loopRole{Worktree: name, CreateAt: createAt, Model: approval.ReviewLoopModel(params, role.name)}
	}
	if f != nil {
		l.Limits = f.Limits
		if o := f.OriginalModels; o != nil {
			l.Builder.OriginalModel, l.Reviewer.OriginalModel = o.Builder, o.Reviewer
		}
	}
	for _, t := range approval.ReviewLoopTemplates(params) {
		routine := "builder-limits"
		if t.Review {
			routine = "review-limits"
		}
		allowed := slices.Clone(approval.ReviewLoopTemplatePlaceholders[t.Path])
		if l.Create && t.Path == "builder.prompt" {
			allowed = slices.DeleteFunc(allowed, func(s string) bool { return s == "pr" })
		}
		view := loopTemplate{Path: t.Path, Text: t.Text, LimitsRoutine: routine, Placeholders: allowed}
		if t.Path == "builder.prompt" {
			l.Prompt = view
		} else {
			l.Templates = append(l.Templates, view)
		}
	}
	return l
}

// loopModels builds both model selects for a pending loop, keeping a proposed model that is no
// longer configured visible and selected rather than silently choosing another. Both selects sit
// in the freeze form, so the pair submitted is the pair selected.
func (s *Site) loopModels(v approval.View) []loopModelChoice {
	var out []loopModelChoice
	for _, role := range []string{"builder", "reviewer"} {
		proposed := approval.ReviewLoopModel(v.Params, role)
		c := loopModelChoice{Role: role, Field: role + "_model"}
		if !slices.Contains(s.actions.RunModels, proposed) {
			c.Options = append(c.Options, modelOption{proposed, true})
		}
		for _, name := range s.actions.RunModels {
			c.Options = append(c.Options, modelOption{name, name == proposed})
		}
		out = append(out, c)
	}
	return out
}

// loopSelection reads the two model selects of a loop freeze. An absent field keeps the proposal's
// model; a present one must name a configured model or the proposal's own.
func (s *Site) loopSelection(r *http.Request, p approval.Proposal) (builder, reviewer string, ok bool) {
	pick := func(field, role string) (string, bool) {
		values, present := r.PostForm[field]
		if !present {
			return "", true
		}
		proposed := approval.ReviewLoopModel(p.Params, role)
		return values[0], len(values) == 1 && values[0] != "" && (values[0] == proposed || slices.Contains(s.actions.RunModels, values[0]))
	}
	builder, okBuilder := pick("builder_model", "builder")
	reviewer, okReviewer := pick("reviewer_model", "reviewer")
	return builder, reviewer, okBuilder && okReviewer && p.Type == approval.ReviewLoop
}

// loopCandidate is the proposal with the selected models in place, for resolution only. The
// freeze still records any change as a model edit.
func loopCandidate(p approval.Proposal, builder, reviewer string) approval.Proposal {
	candidate := p
	candidate.Params = approval.CloneParams(p.Params)
	for role, model := range map[string]string{"builder": builder, "reviewer": reviewer} {
		if r, ok := candidate.Params[role].(approval.Object); ok && model != "" {
			r["model"] = model
		}
	}
	return candidate
}
