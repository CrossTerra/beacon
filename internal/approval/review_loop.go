package approval

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The review loop's statement, hashes and Signal record shapes (phase 17, contract format 3).
// The socket does not accept agent.review_loop yet (it answers unavailable until the engine
// can run a loop); these are the shapes its intake, freeze, engine and records use.
const (
	ReviewLoop          Action = "agent.review_loop"
	ReviewThreadResolve Action = "github.review_thread.resolve" // a loop child; never proposed on its own

	// ReviewLoopTemplateMax bounds each template, builder.prompt and each limits text, in Unicode scalars.
	ReviewLoopTemplateMax = 16_000

	// LoopGateDocsOnly is the Bugbot check gate code for a configured docs-only waiver.
	// It is valid only in loop gates and loop-made merges, never in an ordinary merge.
	LoopGateDocsOnly = "docs_only"

	reviewLoopRecordFeature = "review_loop_records"

	// ReviewNotIndependent refuses a statement whose two models share a provider segment.
	ReviewNotIndependent = "review_not_independent"
)

// ReviewLoopPhases are the plain phases an app.loop.step record can name.
var ReviewLoopPhases = []string{"prepare", "build", "open_pr", "review", "fix", "gates", "merge", "merge_wait"}

// ReviewLoopVerdicts are the wire words for a parsed verdict line.
var ReviewLoopVerdicts = []string{"approve", "approve_with_nits", "request_changes"}

// ReviewLoopOutcomes are the outcomes of app.loop.ended.
var ReviewLoopOutcomes = []string{"merged", "approved", "stopped", "expired", "declined"}

// ReviewLoopStopReasons are the reasons of a stopped loop. The deadline is the expired outcome
// and Cancel loop is the declined outcome, so neither appears here.
var ReviewLoopStopReasons = []string{
	"cap_review_rounds", "cap_gate_rounds", "cap_runs",
	"run_failed", "model_unavailable", "worktree_failed", "reviewer_worktree_dirty", "partial_clone_unsupported",
	"verdict_unreadable", "verdict_head_mismatch",
	"build_pushed_nothing", "fix_pushed_nothing", "history_rewritten", "head_moved_externally", "pr_closed",
	"pr_merged_elsewhere", "pr_draft", "pr_not_created", "base_changed", "identity_changed",
	"changes_requested",
	"bugbot_disputed", "bugbot_not_run", "bugbot_resolution_unavailable",
	"checks_stalled", "merge_expired", "merge_blocked",
}

// ReviewLoopRefusals are intake and freeze refusal codes. They are local replies, not record fields.
var ReviewLoopRefusals = []string{
	"template_placeholder", ReviewNotIndependent, "model_unavailable", "limits_unavailable", "git_unavailable",
	"worktree_root_unconfigured", "worktree_exists", "worktree_branch_exists", "worktree_missing", "pr_draft",
	"partial_clone_unsupported", "repository_not_configured", ReviewLoopPRRequired,
}

var (
	githubNodeID = pattern(`[A-Za-z0-9_=+/-]{1,100}`)
	// loopWorktreeName is lowercase only, so no two loop worktree names can name one directory on a
	// case-insensitive file system.
	loopWorktreeName   = pattern(`[a-z0-9][a-z0-9._-]{0,99}`)
	reviewThreadNative = pattern(`github:review_thread:PRRT_[A-Za-z0-9_-]{1,100}`)
	fullSHA            = pattern(`[0-9a-f]{40}`)
	loopTemplate       = field{max: ReviewLoopTemplateMax}
)

// ReviewLoopLimits are the released limits texts bound into the statement at freeze.
// They are hashed in approved_hash beside params, never inside params.
type ReviewLoopLimits struct {
	Builder string `json:"builder"`
	Review  string `json:"review"`
}

func (l ReviewLoopLimits) check() error {
	if !loopTemplate.matches(l.Builder) {
		return Invalid("/limits/builder")
	}
	if !loopTemplate.matches(l.Review) {
		return Invalid("/limits/review")
	}
	return nil
}

func (l ReviewLoopLimits) object() Object { return Object{"builder": l.Builder, "review": l.Review} }

// ReviewLoopModels holds the proposed models replaced at freeze, by role.
type ReviewLoopModels struct {
	Builder  string `json:"builder,omitempty"`
	Reviewer string `json:"reviewer,omitempty"`
}

func (m ReviewLoopModels) object() Object {
	o := Object{}
	setText(o, "builder", m.Builder)
	setText(o, "reviewer", m.Reviewer)
	return o
}

func intIn(v any, lo, hi int64) bool {
	n, ok := v.(int64)
	return ok && lo <= n && n <= hi
}

func checkLoopObject(v any, path string, checks map[string]func(any) bool) (Object, error) {
	o, ok := v.(Object)
	if !ok || o == nil {
		return nil, Invalid(path)
	}
	keys := slices.Sorted(maps.Keys(checks))
	if err := CheckKeys(o, path, keys...); err != nil {
		return nil, err
	}
	for _, k := range keys {
		value, present := o[k]
		if !present || !checks[k](value) {
			return nil, Invalid(path + "/" + k)
		}
	}
	return o, nil
}

func nullableSHA(v any) bool { return v == nil || fullSHA.matches(v) }

// CheckReviewLoopParams checks the shape and bounds of normalized statement parameters: every
// field is present, as intake writes them before hashing. Cross-field rules that need settings
// (placeholders, the launch rule, the repository allowlist) belong to intake.
func CheckReviewLoopParams(o Object) error {
	if o == nil {
		return Invalid("/params")
	}
	if err := CheckKeys(o, "/params", "repo", "base", "branch", "pr", "create", "checkout", "builder", "reviewer",
		"templates", "caps", "fix_nits", "bugbot_wait_minutes", "merge", "deadline"); err != nil {
		return err
	}
	_, hasPR := o["pr"]
	create, hasCreate := o["create"]
	if hasPR == hasCreate {
		return Invalid("/params/pr")
	}
	if hasPR && !intIn(o["pr"], 1, 1<<31-1) {
		return Invalid("/params/pr")
	}
	if hasCreate {
		if _, err := checkLoopObject(create, "/params/create", map[string]func(any) bool{
			"title": field{max: 256}.matches, "body": field{max: 20_000, empty: true}.matches,
		}); err != nil {
			return err
		}
	}
	for _, f := range []struct {
		key string
		ok  func(any) bool
	}{
		{"repo", pattern(repo).matches}, {"base", pattern(branch).matches}, {"branch", pattern(branch).matches},
		{"checkout", paramsSchemas[Run]["checkout"].matches},
		{"fix_nits", field{choices: []any{"first_round", "always", "never"}}.matches},
		{"bugbot_wait_minutes", func(v any) bool { return intIn(v, 0, 60) }},
		{"deadline", func(v any) bool { return validLoopTimestamp(v) }},
	} {
		if v, ok := o[f.key]; !ok || !f.ok(v) {
			return Invalid("/params/" + f.key)
		}
	}
	worktree := loopWorktreeName
	if _, err := checkLoopObject(o["builder"], "/params/builder", map[string]func(any) bool{
		"worktree": worktree.matches, "create_at": nullableSHA, "model": model.matches, "prompt": loopTemplate.matches,
	}); err != nil {
		return err
	}
	if _, err := checkLoopObject(o["reviewer"], "/params/reviewer", map[string]func(any) bool{
		"worktree": worktree.matches, "create_at": nullableSHA, "model": model.matches,
	}); err != nil {
		return err
	}
	if _, err := checkLoopObject(o["templates"], "/params/templates", map[string]func(any) bool{
		"review": loopTemplate.matches, "fix": loopTemplate.matches, "gate_fix": loopTemplate.matches, "update": loopTemplate.matches,
	}); err != nil {
		return err
	}
	if _, err := checkLoopObject(o["caps"], "/params/caps", map[string]func(any) bool{
		"review_rounds": func(v any) bool { return intIn(v, 1, 5) },
		"gate_rounds":   func(v any) bool { return intIn(v, 0, 5) },
		"runs":          func(v any) bool { return intIn(v, 2, 20) },
	}); err != nil {
		return err
	}
	merge, err := checkLoopObject(o["merge"], "/params/merge", map[string]func(any) bool{
		"mode":   field{choices: []any{"include", "off"}}.matches,
		"method": func(v any) bool { return v == nil || field{choices: []any{"squash", "merge"}}.matches(v) },
	})
	if err != nil {
		return err
	}
	if (merge["mode"] == "off") != (merge["method"] == nil) {
		return Invalid("/params/merge/method")
	}
	return nil
}

func validLoopTimestamp(v any) bool {
	s, _ := v.(string)
	t, err := time.Parse(time.RFC3339Nano, s)
	return err == nil && s == timestamp(t)
}

func checkReviewLoopDestination(d Object, params Object) error {
	_, create := params["create"]
	_, err := checkLoopObject(d, "/destination", map[string]func(any) bool{
		"repository_node": githubNodeID.matches,
		"pr_node":         func(v any) bool { return create && v == nil || !create && githubNodeID.matches(v) },
		"base":            func(v any) bool { return v == params["base"] },
		"branch":          func(v any) bool { return v == params["branch"] },
		"checkout_id":     label.matches,
		"read_account":    positive.matches,
		"write_account":   positive.matches,
	})
	return err
}

// providerSegments are the lowercased path segments of a model ID other than its final model name.
func providerSegments(id string) []string {
	parts := strings.Split(id, "/")
	out := make([]string, 0, len(parts)-1)
	for _, part := range parts[:len(parts)-1] {
		out = append(out, strings.ToLower(part))
	}
	return out
}

// ReviewModelsIndependent reports whether no lowercased path segment other than the final model
// name of one model equals any such segment of the other. The lowercase comparison is only for
// this check; model IDs are never normalized (DEC-50).
func ReviewModelsIndependent(builder, reviewer string) bool {
	theirs := providerSegments(reviewer)
	return !slices.ContainsFunc(providerSegments(builder), func(s string) bool { return slices.Contains(theirs, s) })
}

func reviewLoopApprovedStatement(id string, params Object, limits ReviewLoopLimits, b Binding, salt string) Object {
	return Object{"id": id, "type": string(ReviewLoop), "params": params, "limits": limits.object(),
		"origin": originValue(b.Origin), "account": b.Account, "destination": b.Destination, "salt": salt}
}

// FreezeReviewLoop captures a pending loop's statement: the proposal's parameters with any model
// edits, the released limits texts and the GitHub binding. Directory identities stay local and are
// not arguments. Only the first freeze accepts edits; reapproval uses ReapproveReviewLoop. It is
// not authorization.
func FreezeReviewLoop(p Proposal, b Binding, limits ReviewLoopLimits, builderModel, reviewerModel string) (Frozen, error) {
	if p.Type != ReviewLoop || p.Status != "pending" {
		return Frozen{}, ErrTransition
	}
	return freezeReviewLoop(p, b, limits, builderModel, reviewerModel)
}

// ReapproveReviewLoop returns the persisted statement of a loop that needs reapproval, unchanged
// apart from the proposal version, after checking that it still recomputes exactly from the
// proposal. Nothing about it can be edited (DEC-108).
func ReapproveReviewLoop(p Proposal, persisted Frozen) (Frozen, error) {
	if p.Type != ReviewLoop || p.Status != "needs_reapproval" || persisted.ID != p.ID || persisted.Limits == nil {
		return Frozen{}, ErrTransition
	}
	var builder, reviewer string
	if o := persisted.OriginalModels; o != nil {
		approved := func(role string) string { m, _ := persisted.Params[role].(Object); return text(m, "model") }
		if o.Builder != "" {
			builder = approved("builder")
		}
		if o.Reviewer != "" {
			reviewer = approved("reviewer")
		}
	}
	f, err := freezeReviewLoop(p, persisted.Binding, *persisted.Limits, builder, reviewer)
	if err != nil {
		return Frozen{}, ErrTransition
	}
	if stored, err := paramsDigest(ReviewLoop, persisted.Params, p.Salt); err != nil || stored != f.ParamsHash || f.Hash != persisted.Hash || f.ParamsHash != persisted.ParamsHash || !sameModels(f.OriginalModels, persisted.OriginalModels) {
		return Frozen{}, ErrTransition
	}
	return f, nil
}

func sameModels(a, b *ReviewLoopModels) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func freezeReviewLoop(p Proposal, b Binding, limits ReviewLoopLimits, builderModel, reviewerModel string) (Frozen, error) {
	if err := CheckReviewLoopStatement(p.Params); err != nil {
		return Frozen{}, err
	}
	if !label.matches(b.Account) {
		return Frozen{}, Invalid("/account")
	}
	if !httpsOrigin.matches(b.Origin) {
		return Frozen{}, Invalid("/origin")
	}
	if err := checkReviewLoopDestination(b.Destination, p.Params); err != nil {
		return Frozen{}, err
	}
	if err := limits.check(); err != nil {
		return Frozen{}, err
	}
	if err := checkReviewLoopBudget(p.Params, limits); err != nil {
		return Frozen{}, err
	}
	b.Destination = maps.Clone(b.Destination)
	f := Frozen{Binding: b, ID: p.ID, Version: p.Version, Params: cloneParams(p.Params), Limits: &limits}
	var original ReviewLoopModels
	for _, role := range []struct {
		key, selected string
		original      *string
	}{{"builder", builderModel, &original.Builder}, {"reviewer", reviewerModel, &original.Reviewer}} {
		if role.selected == "" {
			continue
		}
		if !model.matches(role.selected) {
			return Frozen{}, Invalid("/params/" + role.key + "/model")
		}
		params := f.Params[role.key].(Object)
		if current := text(params, "model"); current != role.selected {
			*role.original = current
			params["model"] = role.selected
		}
	}
	builder, reviewer := text(f.Params["builder"].(Object), "model"), text(f.Params["reviewer"].(Object), "model")
	if !ReviewModelsIndependent(builder, reviewer) {
		return Frozen{}, Refusal{Code: ReviewNotIndependent}
	}
	if original != (ReviewLoopModels{}) {
		f.OriginalModels = &original
	}
	var err error
	if f.ParamsHash, err = paramsDigest(ReviewLoop, f.Params, p.Salt); err != nil {
		return Frozen{}, err
	}
	f.Hash, err = digest(reviewLoopApprovedStatement(p.ID, f.Params, limits, b, p.Salt))
	return f, err
}

func (f Frozen) reviewLoopEdited() []any {
	edited := []any{}
	if f.OriginalModels != nil && f.OriginalModels.Builder != "" {
		edited = append(edited, "builder.model")
	}
	if f.OriginalModels != nil && f.OriginalModels.Reviewer != "" {
		edited = append(edited, "reviewer.model")
	}
	return edited
}

func reviewLoopSubject(loop Proposal, who SignalIdentity) (string, error) {
	if !ValidSignalHandle(who.Handle) || !ValidID(loop.ID, "apr") {
		return "", Invalid("/subject")
	}
	return "review-loop:" + who.Handle + ":" + strings.TrimPrefix(loop.ID, "apr_"), nil
}

func reviewThreadSubject(params Object) string {
	n, _ := params["number"].(int64)
	if !pattern(repo).matches(params["repo"]) || n <= 0 {
		return ""
	}
	return "github:pr:" + strings.ToLower(text(params, "repo")) + "#" + strconv.FormatInt(n, 10)
}

// loopRecordKind limits the loop's own and the thread resolution's records to the published shapes.
func (a Action) loopRecordKind(kind string) bool {
	switch a {
	case ReviewLoop:
		return slices.Contains([]string{"proposed", "approved", "declined", "withdrawn", "expired", "needs_reapproval"}, kind)
	case ReviewThreadResolve:
		return slices.Contains([]string{"executed", "failed", "outcome_unknown"}, kind)
	}
	return true
}

// loopLinked reports whether a proposal's records fall under the review loop's delivery rule.
func (p Proposal) loopLinked() bool {
	return p.Type == ReviewLoop || p.Type == ReviewThreadResolve || p.Loop != ""
}

// validLoopChild checks the published shapes of a loop's own and its children's records: a child
// names a loop other than itself and has no agent session or proposing run, a child run never continues a session, a child merge is always a
// when-ready merge, and a child PR is never a draft.
func (p Proposal) validLoopChild() bool {
	if p.Type == ReviewLoop {
		return p.Loop == ""
	}
	if !ValidID(p.Loop, "apr") || p.Loop == p.ID || p.Session != "" || p.Peer.RunID != "" {
		return false // Beacon proposes a child for its loop; no agent session or run does
	}
	switch p.Type {
	case Run:
		_, continues := p.Params["continue"]
		_, worktree := p.Params["worktree"]
		return !continues && worktree
	case Merge:
		return p.WhenReady()
	case PRCreate:
		return p.Params["draft"] == false
	case ReviewThreadResolve:
		return true
	}
	return false
}

// LoopChild links a child proposal to this loop and copies the loop's delivery choice, so a child
// is delivered exactly when its loop is, whatever the child's own action type would choose. For a
// loop and its children, SignalLocalOnly is always !LoopRecords: at insertion, here and on replay.
func (p Proposal) LoopChild(child Proposal) Proposal {
	child.Loop, child.LoopRecords, child.SignalLocalOnly = p.ID, p.LoopRecords, !p.LoopRecords
	return child
}

// LoopStep is the plain content of one app.loop.step record.
type LoopStep struct {
	Phase       string      `json:"phase"`
	Round       int64       `json:"round"`
	Head        string      `json:"head,omitempty"`         // the pinned head, when there is one
	Verdict     string      `json:"verdict,omitempty"`      // the last verdict word, when there is one
	VerdictHead string      `json:"verdict_head,omitempty"` // the head that verdict named
	Gates       *MergeGates `json:"gate_reasons,omitempty"`
	Children    []string    `json:"children,omitempty"` // proposal IDs of the children this step started or waits on
	NeedsPerson bool        `json:"needs_person,omitempty"`
}

// LoopEnd is the plain content of the app.loop.ended record.
type LoopEnd struct {
	Outcome string `json:"outcome"`
	Reason  string `json:"reason,omitempty"`
	Error   string `json:"error,omitempty"` // Beacon's code, only with run_failed
	Head    string `json:"head,omitempty"`
	Native  string `json:"native,omitempty"` // the merge native ID, only with merged
}

const maxLoopChildren = 20

func validLoopGates(g MergeGates) bool {
	if g[3] == LoopGateDocsOnly {
		g[3] = "not_evaluated"
	}
	return g.Valid()
}

func (s LoopStep) metadata() (Object, error) {
	m := Object{"phase": s.Phase, "round": s.Round, "needs_person": s.NeedsPerson}
	if !slices.Contains(ReviewLoopPhases, s.Phase) {
		return nil, Invalid("/metadata/phase")
	}
	if s.Round < 0 || s.Round > 20 {
		return nil, Invalid("/metadata/round")
	}
	if s.Head != "" && !fullSHA.matches(s.Head) {
		return nil, Invalid("/metadata/head")
	}
	setText(m, "head", s.Head)
	if (s.Verdict == "") != (s.VerdictHead == "") || s.Verdict != "" && (!slices.Contains(ReviewLoopVerdicts, s.Verdict) || !fullSHA.matches(s.VerdictHead)) {
		return nil, Invalid("/metadata/verdict")
	}
	setText(m, "verdict", s.Verdict)
	setText(m, "verdict_head", s.VerdictHead)
	if s.Gates != nil {
		if !validLoopGates(*s.Gates) {
			return nil, Invalid("/metadata/gate_reasons")
		}
		m["gate_reasons"] = s.Gates.signalWire()
	}
	if len(s.Children) > maxLoopChildren {
		return nil, Invalid("/metadata/children")
	}
	children := make([]any, 0, len(s.Children))
	for i, id := range s.Children {
		if !ValidID(id, "apr") || slices.Contains(s.Children[:i], id) {
			return nil, Invalid("/metadata/children")
		}
		children = append(children, id)
	}
	m["children"] = children
	return m, nil
}

func (e LoopEnd) metadata() (Object, error) {
	if !slices.Contains(ReviewLoopOutcomes, e.Outcome) {
		return nil, Invalid("/metadata/outcome")
	}
	var reason bool
	switch e.Outcome {
	case "merged", "approved":
		reason = e.Reason == "" && e.Head != ""
	case "declined", "expired":
		reason = e.Reason == map[string]string{"declined": "declined", "expired": "deadline"}[e.Outcome]
	case "stopped":
		reason = slices.Contains(ReviewLoopStopReasons, e.Reason)
	}
	if !reason {
		return nil, Invalid("/metadata/reason")
	}
	if (e.Reason == "run_failed") != (e.Error != "") || e.Error != "" && !statusCode.matches(e.Error) {
		return nil, Invalid("/metadata/error")
	}
	if (e.Outcome == "merged") != (e.Native != "") || e.Native != "" && !mergeNative.matches(e.Native) {
		return nil, Invalid("/metadata/native")
	}
	if e.Head != "" && !fullSHA.matches(e.Head) {
		return nil, Invalid("/metadata/head")
	}
	m := Object{"outcome": e.Outcome}
	setText(m, "reason", e.Reason)
	setText(m, "error", e.Error)
	setText(m, "head", e.Head)
	setText(m, "native", e.Native)
	return m, nil
}

func loopRecord(journal string, seq int64, at time.Time, loop Proposal, who SignalIdentity, recordType string, m Object) ([]byte, error) {
	if !ValidID(who.Person, "act") {
		return nil, Invalid("/metadata/person")
	}
	if loop.Type != ReviewLoop {
		return nil, Invalid("/type")
	}
	subject, err := reviewLoopSubject(loop, who)
	if err != nil {
		return nil, err
	}
	m["proposal"], m["person"], m["action"] = loop.ID, who.Person, string(ReviewLoop)
	return boundedRecord(Object{"version": int64(1), "key": recordKey(journal, seq), "type": recordType,
		"subject": subject, "occurred_at": timestamp(at), "metadata": m})
}

// LoopStepRecord projects one engine step onto the loop's subject. The caller checks delivery
// (queuesSignalRecord("loop_step")) before queueing it.
func LoopStepRecord(journal string, seq int64, at time.Time, loop Proposal, who SignalIdentity, step LoopStep) ([]byte, error) {
	m, err := step.metadata()
	if err != nil {
		return nil, err
	}
	return loopRecord(journal, seq, at, loop, who, "app.loop.step", m)
}

// LoopEndRecord projects the loop's end onto its subject.
func LoopEndRecord(journal string, seq int64, at time.Time, loop Proposal, who SignalIdentity, end LoopEnd) ([]byte, error) {
	m, err := end.metadata()
	if err != nil {
		return nil, err
	}
	return loopRecord(journal, seq, at, loop, who, "app.loop.ended", m)
}
