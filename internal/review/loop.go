package review

import (
	"net/http"
	"slices"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

// ModelCheck is a model preflight's recorded state, as the service's preflight record reports it.
type ModelCheck struct {
	Model, State string
	At           time.Time
}

// loopModelChoice is one role's model select on a pending loop's page, with its check state.
type loopModelChoice struct {
	Role, Field string
	Options     []modelOption
	Check       ModelCheck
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
// longer configured visible and selected rather than silently choosing another.
func (s *Site) loopModels(v approval.View, at time.Time) []loopModelChoice {
	var out []loopModelChoice
	for _, role := range []string{"builder", "reviewer"} {
		proposed := approval.ReviewLoopModel(v.Params, role)
		c := loopModelChoice{Role: role, Field: role + "_model", Check: ModelCheck{Model: proposed, State: "unchecked"}}
		if !slices.Contains(s.actions.RunModels, proposed) {
			c.Options = append(c.Options, modelOption{proposed, true})
		}
		for _, name := range s.actions.RunModels {
			c.Options = append(c.Options, modelOption{name, name == proposed})
		}
		if s.actions.LoopModels != nil {
			if checks := s.actions.LoopModels(false, proposed); len(checks) == 1 {
				c.Check = checks[0]
			}
		}
		out = append(out, c)
	}
	return out
}

// loopSelection reads the two model selects of a loop freeze. An absent field keeps the proposal's
// model; a present one must name a configured model.
func (s *Site) loopSelection(r *http.Request, p approval.Proposal) (builder, reviewer string, ok bool) {
	pick := func(field string) (string, bool) {
		values, present := r.PostForm[field]
		if !present {
			return "", true
		}
		return values[0], len(values) == 1 && values[0] != "" && slices.Contains(s.actions.RunModels, values[0])
	}
	builder, okBuilder := pick("builder_model")
	reviewer, okReviewer := pick("reviewer_model")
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

// startLoopChecks starts the preflight of any selected model without a recent pass. It returns
// at once: freeze reads only the recorded result (DEC-105).
func (s *Site) startLoopChecks(models ...string) {
	if s.actions.LoopModels != nil {
		s.actions.LoopModels(true, models...)
	}
}

// Label is the check state as the page words it.
func (c ModelCheck) Label() string {
	switch c.State {
	case "passed":
		return "passed " + c.At.UTC().Format("15:04 UTC") + "; a review must start within ten minutes of it"
	case "checking":
		return "checking now"
	case "failed":
		return "failed " + c.At.UTC().Format("15:04 UTC") + "; choose another model or review again to retry"
	case "stale":
		return "passed more than ten minutes ago; reviewing starts a new check"
	}
	return "not checked yet; reviewing starts a check"
}
