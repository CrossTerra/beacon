package approval

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Intake defaults and bounds for a review loop statement (phase 17, caps table).
const (
	ReviewLoopDefaultDeadline = 12 * time.Hour
	ReviewLoopMaxDeadline     = 24 * time.Hour

	// ReviewLoopTemplatePlaceholder refuses a template naming a placeholder it may not use.
	ReviewLoopTemplatePlaceholder = "template_placeholder"
	// ReviewLoopLimitsUnavailable refuses a freeze without both released limits texts.
	ReviewLoopLimitsUnavailable = "limits_unavailable"
	// ReviewLoopModelUnavailable refuses a model that is not in Beacon's configured model list.
	ReviewLoopModelUnavailable = "model_unavailable"
	// ReviewLoopPRDraft refuses a draft pull request at intake or freeze.
	ReviewLoopPRDraft = "pr_draft"
	// ReviewLoopPRRequired refuses a statement with create: this build runs a loop only on an
	// existing pull request, which the assistant opens first with github.pr.create.
	ReviewLoopPRRequired = "pr_required"
	// ReviewLoopMergeIncludeUnavailable refuses merge mode include: in this build a loop ends
	// approved at a green head and the assistant then proposes an ordinary when-ready merge.
	ReviewLoopMergeIncludeUnavailable = "merge_include_unavailable"
)

var reviewLoopDefaults = map[string]any{"fix_nits": "first_round", "bugbot_wait_minutes": int64(15)}

var reviewLoopCapDefaults = map[string]int64{"review_rounds": 3, "gate_rounds": 3, "runs": 12}

// loopPlaceholder matches one placeholder token. Expansion (slice 3) fills only exact tokens in
// one pass; here any token whose name a template may not use refuses the statement.
var loopPlaceholder = regexp.MustCompile(`\{\{([^{}]*)\}\}`)

var (
	loopCommonPlaceholders = []string{"repo", "pr", "base", "branch", "head", "round"}
	// ReviewLoopTemplatePlaceholders are the placeholders each template may use, by its path in
	// the statement. builder.prompt loses {{pr}} when the loop creates the PR.
	ReviewLoopTemplatePlaceholders = map[string][]string{
		"builder.prompt":     loopCommonPlaceholders,
		"templates.review":   append(slices.Clone(loopCommonPlaceholders), "previous_head", "findings", "threads"),
		"templates.fix":      append(slices.Clone(loopCommonPlaceholders), "previous_head", "findings"),
		"templates.gate_fix": append(slices.Clone(loopCommonPlaceholders), "previous_head", "threads", "checks"),
		"templates.update":   loopCommonPlaceholders,
	}
)

// ReviewLoopTemplate is one template of a statement, with the limits text appended to its children.
type ReviewLoopTemplate struct {
	Path   string // builder.prompt or templates.<name>
	Text   string
	Review bool // review children get the review limits; every other child gets the builder limits
}

// ReviewLoopTemplates lists a normalized statement's templates in a fixed order.
func ReviewLoopTemplates(params Object) []ReviewLoopTemplate {
	builder, _ := params["builder"].(Object)
	templates, _ := params["templates"].(Object)
	out := []ReviewLoopTemplate{{Path: "builder.prompt", Text: text(builder, "prompt")}}
	for _, name := range []string{"review", "fix", "gate_fix", "update"} {
		out = append(out, ReviewLoopTemplate{Path: "templates." + name, Text: text(templates, name), Review: name == "review"})
	}
	return out
}

func (t ReviewLoopTemplate) pointer() string {
	return "/params/" + strings.ReplaceAll(t.Path, ".", "/")
}

// FixedText is the template with every placeholder token removed: the text that does not
// depend on data Beacon reads.
func (t ReviewLoopTemplate) FixedText() string { return loopPlaceholder.ReplaceAllString(t.Text, "") }

func (t ReviewLoopTemplate) allowed(create bool) []string {
	allowed := ReviewLoopTemplatePlaceholders[t.Path]
	if create && t.Path == "builder.prompt" {
		allowed = slices.DeleteFunc(slices.Clone(allowed), func(s string) bool { return s == "pr" })
	}
	return allowed
}

func checkReviewLoopPlaceholders(params Object) error {
	_, create := params["create"]
	for _, t := range ReviewLoopTemplates(params) {
		allowed := t.allowed(create)
		for _, m := range loopPlaceholder.FindAllStringSubmatch(t.Text, -1) {
			if !slices.Contains(allowed, m[1]) {
				return Refusal{Code: ReviewLoopTemplatePlaceholder, Detail: t.Path + " uses a placeholder it may not use."}
			}
		}
	}
	return nil
}

// checkReviewLoopBudget refuses a template whose fixed text plus the limits its children get is
// over the template bound (DEC-101).
func checkReviewLoopBudget(params Object, limits ReviewLoopLimits) error {
	for _, t := range ReviewLoopTemplates(params) {
		l := limits.Builder
		if t.Review {
			l = limits.Review
		}
		if utf8.RuneCountInString(t.FixedText())+utf8.RuneCountInString(l) > ReviewLoopTemplateMax {
			return Invalid(t.pointer())
		}
	}
	return nil
}

// ReviewLoopLaunches is how many agent.run launches would reach both round caps: the build and
// its first review, then a fix and a fresh review for every review and gate round.
func ReviewLoopLaunches(params Object) int64 {
	caps, _ := params["caps"].(Object)
	r, _ := caps["review_rounds"].(int64)
	g, _ := caps["gate_rounds"].(int64)
	return 2 + 2*(r+g)
}

// NormalizeReviewLoopParams writes every default into a copy of the proposer's parameters, as
// intake does before hashing: caps, fix_nits, bugbot_wait_minutes, a null create_at, a null
// merge method with mode off, and a deadline 12 hours after at. A proposer's deadline is
// rewritten in the millisecond UTC form. Shape errors are left for the statement check.
func NormalizeReviewLoopParams(o Object, at time.Time) Object {
	n := cloneParams(o)
	if n == nil {
		return nil
	}
	for k, v := range reviewLoopDefaults {
		if _, ok := n[k]; !ok {
			n[k] = v
		}
	}
	caps, present := n["caps"].(Object)
	if _, set := n["caps"]; !set {
		caps, present = Object{}, true
		n["caps"] = caps
	}
	if present {
		for k, v := range reviewLoopCapDefaults {
			if _, ok := caps[k]; !ok {
				caps[k] = v
			}
		}
	}
	for _, role := range []string{"builder", "reviewer"} {
		if r, ok := n[role].(Object); ok {
			if _, set := r["create_at"]; !set {
				r["create_at"] = nil
			}
		}
	}
	if m, ok := n["merge"].(Object); ok {
		if _, set := m["method"]; !set && m["mode"] == "off" {
			m["method"] = nil
		}
	}
	if v, set := n["deadline"]; !set {
		n["deadline"] = timestamp(at.Add(ReviewLoopDefaultDeadline))
	} else if t := parseMergeDeadline(v); !t.IsZero() {
		n["deadline"] = timestamp(t)
	}
	return n
}

// CheckReviewLoopStatement checks a normalized statement's shape and the cross-field intake
// rules that need no settings: distinct worktrees, the launch rule and placeholders per
// template. Independence is checked by intake and again by freeze after any model edit.
func CheckReviewLoopStatement(params Object) error {
	if err := CheckReviewLoopParams(params); err != nil {
		return err
	}
	builder, reviewer := params["builder"].(Object), params["reviewer"].(Object)
	if builder["worktree"] == reviewer["worktree"] {
		return Invalid("/params/reviewer/worktree")
	}
	caps := params["caps"].(Object)
	larger := max(caps["review_rounds"].(int64), caps["gate_rounds"].(int64))
	if caps["runs"].(int64) < 2+2*larger {
		return Invalid("/params/caps/runs")
	}
	return checkReviewLoopPlaceholders(params)
}

// CheckReviewLoopIntake applies every rule intake can check without settings or reads to a
// normalized statement submitted at at.
func CheckReviewLoopIntake(params Object, at time.Time) error {
	if err := CheckReviewLoopStatement(params); err != nil {
		return err
	}
	if _, create := params["create"]; create {
		return ReviewLoopCreateRefusal()
	}
	if ReviewLoopMergeIncluded(params) {
		return ReviewLoopIncludeRefusal()
	}
	if !ReviewModelsIndependent(ReviewLoopModel(params, "builder"), ReviewLoopModel(params, "reviewer")) {
		return Refusal{Code: ReviewNotIndependent}
	}
	deadline := parseMergeDeadline(params["deadline"])
	if !deadline.After(at) || deadline.After(at.Add(ReviewLoopMaxDeadline)) {
		return Invalid("/params/deadline")
	}
	return nil
}

// ReviewLoopCreateRefusal refuses a loop that would open its own pull request. The statement's
// create shape stays in the published contract; this build makes no GitHub write for a loop.
func ReviewLoopCreateRefusal() error {
	return Refusal{Code: ReviewLoopPRRequired, Detail: "Open the pull request first with github.pr.create, then start the loop on it with pr."}
}

// ReviewLoopMergeIncluded reports a statement with merge mode include.
func ReviewLoopMergeIncluded(params Object) bool {
	merge, _ := params["merge"].(Object)
	return merge["mode"] == "include"
}

// ReviewLoopIncludeRefusal refuses a loop that would make its own merge. The statement's include
// mode stays in the published contract; a loop that merges needs its own amendment, because it
// would hold the GitHub write token until the merge.
func ReviewLoopIncludeRefusal() error {
	return Refusal{Code: ReviewLoopMergeIncludeUnavailable, Detail: "Use merge mode off. When the loop ends approved, propose an ordinary when-ready github.merge pinned to its head."}
}

// checkReviewLoopRequest is the parameter check for a proposer's request and for a stored
// statement: it normalizes a copy first, so defaults may be absent. The deadline's distance from
// submission is checked by intake, which knows the time.
func checkReviewLoopRequest(o Object) error {
	if o == nil {
		return Invalid("/params")
	}
	return CheckReviewLoopStatement(NormalizeReviewLoopParams(o, time.Unix(0, 0)))
}

// ReviewLoopModel returns the model of the builder or reviewer role.
func ReviewLoopModel(params Object, role string) string {
	r, _ := params[role].(Object)
	return text(r, "model")
}

// ReviewLoopWorktree returns the worktree name and create_at ("" for an existing worktree).
func ReviewLoopWorktree(params Object, role string) (name, createAt string) {
	r, _ := params[role].(Object)
	return text(r, "worktree"), text(r, "create_at")
}

// ReviewLoopDirectories are the local directory identities freeze binds by DEC-59/DEC-60's
// checks: the checkout's and each worktree that already exists. They are kept only in the frozen
// journal approval, as merge evidence is, and are never hashed or sent. A worktree the loop will
// create has no identity until the frame that confirms its creation.
type ReviewLoopDirectories struct {
	Checkout string `json:"checkout"`
	Root     string `json:"root"` // the checkout's worktree root
	Builder  string `json:"builder,omitempty"`
	Reviewer string `json:"reviewer,omitempty"`
}

var directoryIdentity = pattern(`vol:[0-9]{1,20}/inode:[0-9]{1,20}`)

func (d *ReviewLoopDirectories) valid(params Object) bool {
	if d == nil || !directoryIdentity.matches(d.Checkout) || !directoryIdentity.matches(d.Root) {
		return false
	}
	for _, role := range []struct {
		name, id string
	}{{"builder", d.Builder}, {"reviewer", d.Reviewer}} {
		_, createAt := ReviewLoopWorktree(params, role.name)
		if createAt != "" && role.id != "" || createAt == "" && !directoryIdentity.matches(role.id) {
			return false
		}
	}
	return d.Builder == "" || d.Builder != d.Reviewer && d.Builder != d.Checkout
}

// WithDirectories adds the local directory identities to a frozen loop statement. They do not
// change either hash.
func (f Frozen) WithDirectories(d ReviewLoopDirectories) (Frozen, error) {
	if !d.valid(f.Params) {
		return Frozen{}, Invalid("/directories")
	}
	f.Directories = &d
	return f, nil
}

// refreezeReviewLoop recomputes a frozen loop statement from its proposal, as approval and replay
// do before committing or applying it.
func refreezeReviewLoop(p Proposal, f Frozen) (Frozen, error) {
	if f.Limits == nil || !f.Directories.valid(f.Params) {
		return Frozen{}, ErrStale
	}
	bound, err := FreezeReviewLoop(p, f.Binding, *f.Limits, ReviewLoopModel(f.Params, "builder"), ReviewLoopModel(f.Params, "reviewer"))
	if err != nil {
		return Frozen{}, err
	}
	dirs := *f.Directories
	bound.Directories = &dirs
	return bound, nil
}

// ReviewLoopLimitsText is the first top-level fenced markdown block of a released limits routine:
// the lines between an opening fence of three or more backticks or tildes with the info string
// "markdown" and the next closing fence of the same character at least as long. A fence opened with
// any other info string is skipped whole, to its own closing fence, so a markdown example quoted
// inside it is never taken as the limits; an unclosed fence runs to the end. ok is false when there
// is no such block or it is empty.
func ReviewLoopLimitsText(routine string) (string, bool) {
	lines := strings.Split(strings.ReplaceAll(routine, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		fence, info, ok := openingFence(lines[i])
		if !ok {
			continue
		}
		end := len(lines)
		for k := i + 1; k < len(lines); k++ {
			if closingFence(lines[k], fence) {
				end = k
				break
			}
		}
		if info == "markdown" {
			if end == len(lines) {
				return "", false
			}
			block := strings.Join(lines[i+1:end], "\n")
			return block, strings.TrimSpace(block) != ""
		}
		i = end
	}
	return "", false
}

func openingFence(line string) (fence, info string, ok bool) {
	trimmed := strings.TrimLeft(line, " ")
	if len(line)-len(trimmed) > 3 || trimmed == "" || trimmed[0] != '`' && trimmed[0] != '~' {
		return "", "", false
	}
	n := len(trimmed) - len(strings.TrimLeft(trimmed, trimmed[:1]))
	if n < 3 {
		return "", "", false
	}
	info = strings.TrimSpace(trimmed[n:])
	if trimmed[0] == '`' && strings.Contains(info, "`") {
		return "", "", false
	}
	if f := strings.Fields(info); len(f) > 0 {
		info = f[0]
	}
	return trimmed[:n], info, true
}

func closingFence(line, fence string) bool {
	trimmed := strings.TrimLeft(line, " ")
	if len(line)-len(trimmed) > 3 {
		return false
	}
	trimmed = strings.TrimRight(trimmed, " \t")
	return len(trimmed) >= len(fence) && strings.Trim(trimmed, fence[:1]) == ""
}

// ReviewLoopDelegation is the one sentence the review page shows for what a loop approval
// delegates (DEC-100).
func ReviewLoopDelegation(params Object, deadline time.Time) string {
	caps, _ := params["caps"].(Object)
	runs, _ := caps["runs"].(int64)
	writes := "opening the pull request with the text shown, resolving Bugbot review threads after a verified fix"
	if _, create := params["create"]; !create {
		writes = "resolving Bugbot review threads after a verified fix"
	}
	merge, _ := params["merge"].(Object)
	if merge["mode"] == "include" {
		writes += ", and merging into " + text(params, "base")
	}
	return "This approval lets Beacon make up to " + strconv.FormatInt(runs, 10) + " unsandboxed OpenCode launches in the " +
		text(params, "checkout") + " checkout and its two worktrees, and these GitHub writes: " + writes +
		", until " + deadline.UTC().Format("2006-01-02 15:04 UTC") + "."
}

// reviewLoopParamsSchema is the discovery schema for agent.review_loop parameters. Intake
// normalizes defaults; the schema lists the shape a proposer sends.
func reviewLoopParamsSchema() Object {
	str := func(max int64) Object { return Object{"type": "string", "minLength": int64(1), "maxLength": max} }
	sha := Object{"type": []any{"string", "null"}, "pattern": fullSHA.pattern.String()}
	worktree := Object{"type": "string", "pattern": loopWorktreeName.pattern.String()}
	modelSchema := Object{"type": "string", "pattern": model.pattern.String()}
	integer := func(lo, hi int64) Object { return Object{"type": "integer", "minimum": lo, "maximum": hi} }
	object := func(required []any, props Object) Object {
		return Object{"type": "object", "additionalProperties": false, "required": required, "properties": props}
	}
	template := str(ReviewLoopTemplateMax)
	props := Object{
		"repo":     Object{"type": "string", "pattern": pattern(repo).pattern.String()},
		"base":     Object{"type": "string", "pattern": pattern(branch).pattern.String()},
		"branch":   Object{"type": "string", "pattern": pattern(branch).pattern.String()},
		"pr":       integer(1, 1<<31-1),
		"create":   object([]any{"title", "body"}, Object{"title": str(256), "body": Object{"type": "string", "maxLength": int64(20_000)}}),
		"checkout": Object{"type": "string", "pattern": paramsSchemas[Run]["checkout"].pattern.String()},
		"builder": object([]any{"worktree", "model", "prompt"}, Object{"worktree": worktree, "create_at": sha, "model": modelSchema,
			"prompt": template}),
		"reviewer":  object([]any{"worktree", "model"}, Object{"worktree": worktree, "create_at": sha, "model": modelSchema}),
		"templates": object([]any{"review", "fix", "gate_fix", "update"}, Object{"review": template, "fix": template, "gate_fix": template, "update": template}),
		"caps": object([]any{}, Object{"review_rounds": integer(1, 5), "gate_rounds": integer(0, 5),
			"runs": Object{"type": "integer", "minimum": int64(2), "maximum": int64(20), "description": "At least 2 + 2 × the larger round cap."}}),
		"fix_nits":            Object{"enum": []any{"first_round", "always", "never"}},
		"bugbot_wait_minutes": integer(0, 60),
		"merge": object([]any{"mode"}, Object{"mode": Object{"enum": []any{"include", "off"}},
			"method": Object{"enum": []any{"squash", "merge", nil}, "description": "Required with include; null or absent with off."}}),
		"deadline": Object{"type": "string", "format": "date-time", "description": "UTC, at most 24 hours from proposal; defaults to 12 hours."},
	}
	return Object{"type": "object", "additionalProperties": false, "properties": props,
		"required": []any{"repo", "base", "branch", "checkout", "builder", "reviewer", "templates", "merge"},
		"oneOf":    []any{Object{"required": []any{"pr"}}, Object{"required": []any{"create"}}}}
}

// validLoopProposal checks what insertion and replay require of a loop's own proposal: no
// supervised proposer, no parent loop, no resume mark and the published statement shape.
// validLoopProposal admits a review loop from an unattributed peer or from the work loop's job, never from
// another supervised run (DEC-100, DEC-120). Call under the journal lock or during replay.
func (j *Journal) validLoopProposal(p Proposal) bool {
	return p.Type == ReviewLoop && (p.Peer.RunID == "" || j.workLoopJobs[p.Peer.RunID] != "") && p.Loop == "" &&
		p.LoopRun == "" && !p.BeaconResume && p.RunnerID == "" && CheckReviewLoopParams(p.Params) == nil
}

// proposingLoop is the loop whose run made a proposal from this peer, or "". It reads only the
// journal's own run records, under the journal lock or during replay.
func (j *Journal) proposingLoop(peer PeerLabel) string {
	if peer.RunID == "" {
		return ""
	}
	if run := j.runsByID[peer.RunID]; run != nil {
		return run.Loop
	}
	return ""
}

// ValidGitHubNodeID checks the shape of a GitHub node ID bound into a loop statement.
func ValidGitHubNodeID(id string) bool { return githubNodeID.matches(id) }

// FreezeLoop captures a loop statement from this resolution with the models the page selected
// ("" keeps the proposal's), adding the local directory identities. It is not authorization.
func (r Resolved) FreezeLoop(p Proposal, builderModel, reviewerModel string) (Frozen, error) {
	if p.Status == "needs_reapproval" {
		// Reapproval freezes the persisted statement again; only the first freeze edits models.
		persisted := r.Persisted
		if persisted == nil || persisted.Directories == nil ||
			builderModel != "" && builderModel != ReviewLoopModel(persisted.Params, "builder") ||
			reviewerModel != "" && reviewerModel != ReviewLoopModel(persisted.Params, "reviewer") {
			return Frozen{}, ErrTransition
		}
		f, err := ReapproveReviewLoop(p, *persisted)
		if err != nil {
			return Frozen{}, err
		}
		return f.WithDirectories(*persisted.Directories)
	}
	if r.Limits == nil || r.Directories == nil {
		return Frozen{}, Refusal{Code: ReviewLoopLimitsUnavailable}
	}
	f, err := FreezeReviewLoop(p, r.Binding, *r.Limits, builderModel, reviewerModel)
	if err != nil {
		return Frozen{}, err
	}
	return f.WithDirectories(*r.Directories)
}

// ReviewLoopTarget is a one-line label for a statement's repository, pull request and branches.
func ReviewLoopTarget(params Object) string {
	pr := "new pull request"
	if n, ok := params["pr"].(int64); ok {
		pr = "#" + strconv.FormatInt(n, 10)
	}
	return text(params, "repo") + " · " + pr + " · " + text(params, "branch") + " → " + text(params, "base")
}

// CloneParams returns a deep copy of action parameters.
func CloneParams(o Object) Object { return cloneParams(o) }
