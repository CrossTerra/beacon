package review

import (
	"errors"
	"net/http"
	"net/url"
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
	Role, Field, Selected string
	Options               []modelOption
	Check                 ModelCheck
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

// loopModels builds both model selects for a pending loop with each selected model's check
// state. picks holds selections carried from a check step; one that is not configured is ignored.
// A proposed model that is no longer configured stays visible and selected rather than silently
// choosing another. Reading the states starts nothing.
func (s *Site) loopModels(v approval.View, picks map[string]string) []loopModelChoice {
	var out []loopModelChoice
	for _, role := range []string{"builder", "reviewer"} {
		proposed := approval.ReviewLoopModel(v.Params, role)
		c := loopModelChoice{Role: role, Field: role + "_model", Selected: proposed}
		if pick := picks[c.Field]; slices.Contains(s.actions.RunModels, pick) {
			c.Selected = pick
		}
		if !slices.Contains(s.actions.RunModels, proposed) {
			c.Options = append(c.Options, modelOption{proposed, proposed == c.Selected})
		}
		for _, name := range s.actions.RunModels {
			c.Options = append(c.Options, modelOption{name, name == c.Selected})
		}
		c.Check = ModelCheck{Model: c.Selected, State: "unchecked"}
		if s.actions.LoopModels != nil {
			if checks := s.actions.LoopModels(false, c.Selected); len(checks) == 1 {
				c.Check = checks[0]
			}
		}
		out = append(out, c)
	}
	return out
}

// loopPicks reads the model selections a check step carried to the proposal page.
func loopPicks(r *http.Request) map[string]string {
	q := r.URL.Query()
	return map[string]string{"builder_model": q.Get("builder_model"), "reviewer_model": q.Get("reviewer_model")}
}

// checkLoopModels is the separate check step for a loop's model selects. It starts a check of each
// selected model without a recent pass, outside any review selection, and returns to the proposal
// page with the selections kept. Freeze only reads the recorded results (DEC-105).
func (s *Site) checkLoopModels(w http.ResponseWriter, r *http.Request) {
	id := r.PostForm.Get("id")
	if !approval.ValidID(id, "apr") || s.actions.LoopModels == nil {
		http.NotFound(w, r)
		return
	}
	v, _, err := s.journal.Get(id, s.now())
	if errors.Is(err, approval.ErrNotFound) || err == nil && v.Type != approval.ReviewLoop {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "journal unavailable", http.StatusServiceUnavailable)
		return
	}
	if !v.Approvable() {
		http.Error(w, "proposal is no longer pending", http.StatusConflict)
		return
	}
	builder, reviewer, ok := s.loopSelection(r, v.Proposal)
	if !ok {
		http.Error(w, "model selection refused", http.StatusBadRequest)
		return
	}
	candidate := loopCandidate(v.Proposal, builder, reviewer)
	builder, reviewer = approval.ReviewLoopModel(candidate.Params, "builder"), approval.ReviewLoopModel(candidate.Params, "reviewer")
	s.actions.LoopModels(true, builder, reviewer)
	q := url.Values{"builder_model": {builder}, "reviewer_model": {reviewer}}
	http.Redirect(w, r, "/p/"+id+"?"+q.Encode(), http.StatusSeeOther)
}

// loopSelection reads the two model selections of a loop check or freeze. An absent field keeps
// the proposal's model; a present one must name a configured model or the proposal's own.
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

// Label is the check state as the page words it.
func (c ModelCheck) Label() string {
	switch c.State {
	case "passed":
		return "passed " + c.At.UTC().Format("15:04 UTC") + "; a review must start within ten minutes of it"
	case "checking":
		return "checking now"
	case "failed":
		return "failed " + c.At.UTC().Format("15:04 UTC") + "; choose another model, or check again"
	case "stale":
		return "passed more than ten minutes ago; check again before reviewing"
	}
	return "not checked yet; check the selected models before reviewing"
}
