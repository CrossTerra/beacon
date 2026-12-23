package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/statefile"
)

type Action string

const (
	Merge        Action = "github.merge"
	PRCreate     Action = "github.pr.create"
	Post         Action = "slack.post"
	Run          Action = "agent.run"
	Rules        Action = "beacon.rules"
	GmailSend    Action = "gmail.send"
	HubSpotDraft Action = "hubspot.email.draft"

	maxText  = 32_000
	maxNote  = 4_000
	Lifetime = 24 * time.Hour
)

func (a Action) local() bool { return a == Run || a == Rules || a == CommandPermit || a == WorkLoop }

// WindowEligible reports whether the action type can use approve-all.
func (a Action) WindowEligible() bool { return a == Merge || a == PRCreate || a == Post || a == Run }

// MergeEvidence is local to a frozen approval, outside the Signal hash and record. Absence means check runs.
type MergeEvidence string

const (
	MergeEvidenceJobs         MergeEvidence = "actions_and_merge_state" // legacy approvals only
	MergeEvidenceWorkflowRuns MergeEvidence = "workflow_runs_and_merge_state"
	MergeEvidenceBugbotRollup MergeEvidence = "workflow_runs_and_bugbot_rollup"
	MergeEvidenceBugbotReview MergeEvidence = "workflow_runs_and_bugbot_review"
	// CI uses workflow runs; only the write token's check-run read can prove Bugbot.
	MergeEvidenceWriteTokenCheckRuns MergeEvidence = "write_token_check_runs"
)

func (m MergeEvidence) valid(action Action) bool {
	return m == "" || action == Merge && (m == MergeEvidenceJobs || m.UsesWorkflowRuns())
}

func (m MergeEvidence) UsesWorkflowRuns() bool {
	return m == MergeEvidenceWorkflowRuns || m == MergeEvidenceBugbotRollup || m == MergeEvidenceBugbotReview ||
		m == MergeEvidenceWriteTokenCheckRuns
}

// If present on disk, the field must name a fallback, not an explicit empty string or null.
// Builds that predate a mode refuse the journal rather than replay it with weaker evidence.
func (m *MergeEvidence) UnmarshalJSON(b []byte) error {
	var value string
	if err := json.Unmarshal(b, &value); err != nil {
		return Invalid("/merge_evidence")
	}
	switch MergeEvidence(value) {
	case MergeEvidenceJobs, MergeEvidenceWorkflowRuns, MergeEvidenceBugbotRollup, MergeEvidenceBugbotReview,
		MergeEvidenceWriteTokenCheckRuns:
	default:
		return Invalid("/merge_evidence")
	}
	*m = MergeEvidence(value)
	return nil
}

// Invalid identifies a bad field without returning its value.
type Invalid string

func (Invalid) Error() string { return "invalid approval field" }

const (
	repo    = `[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}`
	branch  = `[\x21-\x7e]{1,255}`
	slackID = `[A-Z0-9]{1,32}`
	slackTS = `[0-9]{1,16}\.[0-9]{6}`
	opaque  = `[A-Za-z0-9_.:@/-]{1,200}`

	modelProviderMax = 80
	modelNameMax     = 120
	modelVariantMax  = 32
	modelMax         = modelProviderMax + len("/") + modelNameMax + len("#") + modelVariantMax
)

type field struct {
	pattern  *regexp.Regexp
	choices  []any
	max      int // >0: length in Unicode scalars
	positive bool
	boolean  bool
	nullable bool
	optional bool
	array    bool // Gmail address list
	minItems int
	empty    bool
}

func pattern(s string) field { return field{pattern: regexp.MustCompile("^(?:" + s + ")$")} }

var (
	label       = pattern(opaque)
	contextName = pattern(`[\x21-\x7e]{1,200}`)
	httpsOrigin = pattern(`https://[a-z0-9.-]{1,253}(:[0-9]{1,5})?`)
	statusCode  = pattern(`[a-z][a-z0-9_]{0,63}`)
	mergeNative = pattern(`github:merge:[0-9a-f]{40}`)
	slackNative = pattern(`slack:message:` + slackID + `:` + slackTS)
	threadTS    = field{pattern: pattern(slackTS).pattern, nullable: true}
	positive    = field{positive: true}
	model       = pattern(fmt.Sprintf(`[A-Za-z0-9_.:@-]{1,%d}/[A-Za-z0-9_.:@/-]{1,%d}(?:#[a-z0-9_-]{1,%d})?`,
		modelProviderMax, modelNameMax, modelVariantMax))
)

var paramsSchemas = map[Action]map[string]field{
	Merge: {"repo": pattern(repo), "number": positive, "base": pattern(branch),
		"head": pattern(`[0-9a-f]{40}`), "method": {choices: []any{"merge", "squash", "rebase"}},
		"when_ready": {boolean: true, optional: true}, "deadline": {max: 24, optional: true}},
	PRCreate: {"repo": pattern(repo), "head": pattern(branch), "head_sha": pattern(`[0-9a-f]{40}`),
		"base": pattern(branch), "title": {max: 256}, "body": {max: 20_000, empty: true}, "draft": {boolean: true}},
	Post: {"workspace": pattern(slackID), "channel": pattern(slackID), "thread_ts": threadTS, "text": {max: maxText}},
	Run: {"checkout": pattern(`[a-z0-9][a-z0-9_.-]{0,63}`), "prompt": {max: maxText}, "model": model,
		"worktree": {pattern: regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`), optional: true},
		"continue": {pattern: runnerIDPattern, optional: true}},
	Rules: {"rules": {max: maxText}, "private": {max: 8_000}, "base": pattern(`[0-9a-f]{64}`)},
	GmailSend: {"to": {array: true, minItems: 1}, "cc": {array: true, optional: true}, "bcc": {array: true, optional: true},
		"subject": {max: 250, optional: true, empty: true}, "body": {max: 20_000, empty: true},
		"thread_id": {pattern: gmailID.pattern, optional: true}, "in_reply_to": {pattern: gmailID.pattern, optional: true}},
	HubSpotDraft: {"template_id": positive, "name": {max: 200}, "subject": {max: 250}},
}

var destinationSchemas = map[Action]map[string]field{
	Merge:    {"repository_id": positive, "pr": positive, "base": pattern(branch)},
	PRCreate: {"repository_id": positive, "head": pattern(branch), "base": pattern(branch)},
	Post:     {"workspace": pattern(slackID), "channel": pattern(slackID), "thread_ts": threadTS},
	Run:      {"checkout_id": label, "branch": pattern(branch)},
	Rules:    {"collector": {choices: []any{"signal-collector"}}, "base": paramsSchemas[Rules]["base"]},
	GmailSend: {"thread_id": paramsSchemas[GmailSend]["thread_id"], "in_reply_to": paramsSchemas[GmailSend]["in_reply_to"],
		"latest": {pattern: gmailID.pattern, optional: true}},
	HubSpotDraft:  {"portal": positive, "template_id": positive, "updated_at": {max: 35}},
	CommandPermit: {"program": {pattern: CommandProgram}},
	WorkLoop:      {"checkout_id": label, "branch": pattern(branch)},
}

func (f field) matches(v any) bool {
	if f.boolean {
		_, ok := v.(bool)
		return ok
	}
	if f.positive {
		n, ok := v.(int64)
		return ok && n > 0 && n <= maxSafeInteger
	}
	if v == nil {
		return f.nullable
	}
	if f.array {
		list, ok := v.([]any)
		if !ok || len(list) < f.minItems || len(list) > 20 {
			return false
		}
		for _, entry := range list {
			if _, ok := entry.(string); !ok {
				return false
			}
		}
		return true
	}
	s, ok := v.(string)
	if !ok {
		return false
	}
	switch {
	case f.max > 0:
		return (s != "" || f.empty) && utf8.ValidString(s) && utf8.RuneCountInString(s) <= f.max
	case f.pattern != nil:
		return f.pattern.MatchString(s)
	default:
		return slices.Contains(f.choices, any(s))
	}
}

// proposable reports whether a request can name this action type. The review loop's nested
// statement has its own check instead of a flat field list.
func (a Action) proposable() bool {
	return paramsSchemas[a] != nil || a == ReviewLoop || a == CommandPermit || a == WorkLoop
}

func (a Action) ParamsSchema() Object {
	if a == ReviewLoop {
		return reviewLoopParamsSchema()
	}
	if a == CommandPermit {
		return commandParamsSchema()
	}
	if a == WorkLoop {
		return workLoopParamsSchema()
	}
	fields := paramsSchemas[a]
	if fields == nil {
		return nil
	}
	props := Object{}
	required := make([]any, 0, len(fields))
	for _, k := range slices.Sorted(maps.Keys(fields)) {
		f := fields[k]
		if !f.optional {
			required = append(required, k)
		}
		switch {
		case f.boolean:
			props[k] = Object{"type": "boolean"}
		case f.positive:
			props[k] = Object{"type": "integer", "minimum": int64(1), "maximum": int64(maxSafeInteger)}
		case f.array:
			props[k] = Object{"type": "array", "minItems": int64(f.minItems), "maxItems": int64(20), "uniqueItems": true,
				"items": Object{"type": "string", "maxLength": int64(254), "pattern": gmailAddress.pattern.String(), "not": Object{"pattern": `=\?`}}}
		case f.max > 0:
			props[k] = Object{"type": "string", "maxLength": int64(f.max)}
			if !f.empty {
				props[k].(Object)["minLength"] = int64(1)
			}
		case f.pattern != nil:
			var typ any = "string"
			if f.nullable {
				typ = []any{"string", "null"}
			}
			props[k] = Object{"type": typ, "pattern": f.pattern.String()}
		default:
			props[k] = Object{"enum": slices.Clone(f.choices)}
		}
	}
	schema := Object{"type": "object", "additionalProperties": false, "required": required, "properties": props}
	if a == Merge {
		props["when_ready"] = Object{"const": true}
		props["deadline"] = Object{"type": "string", "format": "date-time", "description": "UTC deadline, up to 24 hours from proposal; defaults to 6 hours."}
		schema["dependentRequired"] = Object{"deadline": []any{"when_ready"}}
	}
	if a == GmailSend {
		schema["oneOf"] = []any{
			Object{"required": []any{"subject"}, "not": Object{"anyOf": []any{Object{"required": []any{"thread_id"}}, Object{"required": []any{"in_reply_to"}}}}},
			Object{"required": []any{"thread_id"}, "not": Object{"required": []any{"subject"}}},
		}
	}
	if a == HubSpotDraft {
		for _, k := range []string{"name", "subject"} {
			props[k].(Object)["pattern"] = `^[^\u0000-\u001f\u007f-\u009f]+$`
		}
		props["replacements"] = Object{"type": "array", "maxItems": int64(10), "description": "Each find must be distinct.",
			"items": Object{"type": "object", "additionalProperties": false, "required": []any{"find", "text"}, "properties": Object{
				"find": Object{"type": "string", "pattern": HubSpotPlaceholderPattern},
				"text": Object{"type": "string", "minLength": int64(1), "maxLength": int64(2000)},
			}}}
		schema["required"] = append(required, "replacements")
	}
	return schema
}

// CheckParams also validates a snapshot read back from disk before a handler builds API paths from it.
func (a Action) CheckParams(o Object) error {
	if a == GmailSend {
		return checkGmailParams(o, false)
	}
	if a == HubSpotDraft {
		_, err := DecodeHubSpotDraft(o)
		return err
	}
	if a == ReviewLoop {
		return checkReviewLoopRequest(o)
	}
	if a == CommandPermit {
		return checkPermitParams(o)
	}
	if a == WorkLoop {
		return checkWorkLoopParams(o)
	}
	if err := validate(o, "/params", paramsSchemas[a]); err != nil {
		return err
	}
	if a == PRCreate {
		return checkPRCreateParams(o)
	}
	if a == Merge {
		if v, ok := o["when_ready"]; ok && v != true {
			return Invalid("/params/when_ready")
		}
		if v, ok := o["deadline"]; ok {
			if o["when_ready"] != true || parseMergeDeadline(v).IsZero() {
				return Invalid("/params/deadline")
			}
		}
		if o["when_ready"] == true && (!MergeRepository(text(o, "repo")) || o["number"].(int64) > 1<<31-1) {
			return Invalid("/params")
		}
	}
	if a == Rules {
		b := []byte(text(o, "private"))
		if len(b) > 8_000 {
			return Invalid("/params/private")
		}
		obj, err := ParseObject(b)
		canonical, canonErr := Canonical(obj)
		if err != nil || canonErr != nil || !bytes.Equal(b, canonical) {
			return Invalid("/params/private")
		}
	}
	return nil
}

func validate(v any, path string, fields map[string]field) error {
	o, ok := v.(Object)
	if !ok || fields == nil || o == nil {
		return Invalid(path)
	}
	for _, k := range slices.Sorted(maps.Keys(o)) {
		if _, ok := fields[k]; !ok {
			return Invalid(path + "/" + k)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(fields)) {
		f := fields[k]
		v, present := o[k]
		if !present && f.optional {
			continue
		}
		if !present || !f.matches(v) {
			return Invalid(path + "/" + k)
		}
	}
	return nil
}

type Request struct {
	Type             Action `json:"type"`
	Params           Object `json:"params"`
	Reason           string `json:"reason"`
	Agent            string `json:"agent"`
	Session          string `json:"session,omitempty"`
	Context          string `json:"context,omitempty"` // the proposer's words, never a routing input
	ApprovalRequired bool   `json:"approval_required,omitempty"`
}

// WindowEligible reports whether this proposal can join a window opening or use standing dispatch.
func (r Request) WindowEligible() bool { return r.Type.WindowEligible() && !r.ApprovalRequired }

// BatchEligible reports whether this proposal can share an ordinary batch assertion. Command permits
// share a batch only with each other: they are approved without the write vault (DEC-112).
func (r Request) BatchEligible() bool {
	return !r.ApprovalRequired && !r.WhenReady() && (r.Type == Merge || r.Type == Post || r.Type == CommandPermit)
}

// CheckKeys reports the first unexpected key, using a JSON pointer. Use only in protocol replies, not logs.
func CheckKeys(o Object, path string, allowed ...string) error {
	if k, ok := statefile.UnexpectedKey(o, allowed...); ok {
		return Invalid(path + "/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(k))
	}
	return nil
}

func ParseRequest(o Object) (Request, error) {
	if err := CheckKeys(o, "", "op", "type", "params", "reason", "agent", "context", "approval_required"); err != nil {
		return Request{}, err
	}
	r := Request{Type: Action(text(o, "type")), Reason: text(o, "reason")}
	if v, present := o["approval_required"]; present {
		flag, ok := v.(bool)
		if !ok {
			return Request{}, Invalid("/approval_required")
		}
		r.ApprovalRequired = flag
	}
	if !r.Type.proposable() {
		return Request{}, Invalid("/type")
	}
	params, ok := o["params"].(Object)
	if !ok {
		return Request{}, Invalid("/params")
	}
	if err := r.Type.CheckParams(params); err != nil {
		return Request{}, err
	}
	r.Params = params
	a, ok := o["agent"].(Object)
	if !ok {
		return Request{}, Invalid("/agent")
	}
	if err := CheckKeys(a, "/agent", "name", "session"); err != nil {
		return Request{}, err
	}
	r.Agent = text(a, "name")
	if v, ok := a["session"]; ok {
		if !label.matches(v) {
			return Request{}, Invalid("/agent/session")
		}
		r.Session = v.(string)
	}
	if v, ok := o["context"]; ok {
		c, ok := v.(Object)
		if !ok {
			return Request{}, Invalid("/context")
		}
		if err := CheckKeys(c, "/context", "subject"); err != nil {
			return Request{}, err
		}
		if !contextName.matches(c["subject"]) {
			return Request{}, Invalid("/context/subject")
		}
		r.Context = text(c, "subject")
	}
	return r, r.check()
}

func (r Request) check() error {
	if !r.Type.proposable() {
		return Invalid("/type")
	}
	if err := r.Type.CheckParams(r.Params); err != nil {
		return err
	}
	for _, f := range []struct {
		path string
		ok   bool
	}{
		{"/reason", (field{max: maxNote}).matches(r.Reason)}, {"/agent/name", label.matches(r.Agent)},
		{"/agent/session", r.Session == "" || label.matches(r.Session)},
		{"/context/subject", r.Context == "" || contextName.matches(r.Context)},
	} {
		if !f.ok {
			return Invalid(f.path)
		}
	}
	return nil
}

func text(o Object, key string) string { s, _ := o[key].(string); return s }

// PeerLabel records what the kernel said about the connection. PID and path are local-only labels;
// only a successful lookup by the supervisor can give the peer a RunID.
type PeerLabel struct {
	PID        int         `json:"pid,omitempty"`
	Executable string      `json:"executable,omitempty"`
	RunID      string      `json:"run_id,omitempty"`
	Window     *WindowPeer `json:"window_peer,omitempty"`
}

// WindowPeer is kernel evidence captured by the socket, never from a request or projected to Signal.
type WindowPeer struct {
	Sequence          int64     `json:"sequence,omitempty"`
	Reason            string    `json:"reason,omitempty"`
	PID               int       `json:"pid,omitempty"`
	UniqueID          uint64    `json:"unique_id,omitempty"`
	PIDVersion        uint32    `json:"pid_version,omitempty"`
	AuditSession      uint32    `json:"audit_session,omitempty"`
	ServiceSession    uint32    `json:"service_session,omitempty"`
	Coalitions        [2]uint64 `json:"coalitions"`
	ServiceCoalitions [2]uint64 `json:"service_coalitions"`
	HoldsConnection   bool      `json:"holds_connection,omitempty"`
}

type Proposal struct {
	Request
	ID              string            `json:"id"`
	Salt            string            `json:"salt"`
	ParamsHash      string            `json:"params_hash"`
	Peer            PeerLabel         `json:"peer"`
	RunnerID        string            `json:"runner_id,omitempty"` // the run being proposed, not the proposer
	Slack           *SlackPlacement   `json:"slack_placement,omitempty"`
	Gmail           *GmailPlacement   `json:"gmail_placement,omitempty"`
	HubSpot         *HubSpotPlacement `json:"hubspot_placement,omitempty"`
	MergeLabel      *MergeDisplay     `json:"merge_display,omitempty"`
	SignalLocalOnly bool              `json:"signal_local_only,omitempty"` // fixed at intake, not part of Request or any approval hash
	// BeaconResume marks a run Beacon proposed itself at startup to resume one a restart
	// interrupted (DEC-89). Only AddResume sets it; it is local and never in a hash or record.
	BeaconResume bool      `json:"beacon_resume,omitempty"`
	ProposedAt   time.Time `json:"proposed_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Status       string    `json:"status"`
	Version      int64     `json:"version"`
	// Loop is the proposal ID of the review loop this proposal is a child of. Only the loop
	// engine sets it; children are approved through their loop and follow its delivery choice.
	Loop string `json:"loop,omitempty"`
	// LoopRecords is the explicit Signal record opt-in a loop captures at intake and its children
	// copy. Loop records are default-deny: without it, the loop and its children stay local.
	LoopRecords bool `json:"signal_loop_records,omitempty"`
	// LoopRun marks a proposal made by one of a review loop's runs with that loop's proposal ID.
	// The journal sets it when the proposal is committed and checks it again on replay; it is
	// local and never in a hash or record (DEC-100).
	LoopRun string `json:"loop_run,omitempty"`
}

// WindowEligible also excludes Beacon's own resume proposals: no socket peer made them,
// so no approve-all window covers them or lists them in its opening sheet (DEC-89). A
// proposal from a loop's run, and a loop's own child, are never covered either (DEC-100).
func (p Proposal) WindowEligible() bool {
	return !p.BeaconResume && p.LoopRun == "" && p.Loop == "" && p.Request.WindowEligible()
}

// BatchEligible extends ordinary batches to Beacon's resume proposals, which share a
// batch only with each other (DEC-89). A proposal from a loop's run never joins a batch.
// A proposal from a supervised run (the work loop or an agent run) needs its own approval, except a
// command permit, which only allows one command (DEC-115). Replay still accepts batches committed earlier.
func (p Proposal) BatchEligible() bool {
	return p.LoopRun == "" && p.Loop == "" && (p.Peer.RunID == "" || p.Type == CommandPermit) &&
		(p.BeaconResume || p.Request.BatchEligible())
}

type Binding struct {
	Origin      string `json:"origin"` // empty for local actions (null in the hash)
	Account     string `json:"account"`
	Destination Object `json:"destination"`
}

// Resolved is a binding verified by a handler and the local-only facts shown beside it.
// Only the binding enters the approval hash; display labels never enter a Signal record.
type Resolved struct {
	Binding
	AccountLabel, DestinationLabel string
	Facts                          Object
	RulesReview                    *RulesReview
	GmailReview                    *GmailReview
	HubSpotReview                  *HubSpotReview
	MergeEvidence                  MergeEvidence
	Pin                            io.Closer // live checkout capability, owned by the reviewer; never serialized
	// Busy is set for a run whose checkout another run or loop holds. Approving it queues it.
	Busy *CheckoutBusy
	// A review loop's released limits texts and local directory identities, for FreezeLoop.
	Limits      *ReviewLoopLimits
	Directories *ReviewLoopDirectories
	// Persisted is the statement of a loop that needs reapproval, offered again unchanged.
	Persisted *Frozen
}

// Refusal carries a fixed reason code and optional display-only detail chosen by a handler.
type Refusal struct{ Code, Detail string }

func (r Refusal) Error() string { return r.Code }

type boundedCredentialWait struct{}

// WithBoundedCredentialWait lets interactive selection stop waiting on an uncancellable vault
// without changing how other resolvers hold their enclosing dispatch or preparation locks.
func WithBoundedCredentialWait(ctx context.Context) context.Context {
	return context.WithValue(ctx, boundedCredentialWait{}, true)
}

// BoundsCredentialWait reports whether the resolver may stop waiting before the vault returns.
func BoundsCredentialWait(ctx context.Context) bool {
	return ctx.Value(boundedCredentialWait{}) == true
}

// ErrReadSlotBusy is transient concurrency pressure, not an exhausted read quota.
// Ordinary reviews still display it as the existing busy refusal.
var ErrReadSlotBusy = readSlotBusy{}

type readSlotBusy struct{}

func (readSlotBusy) Error() string { return "busy" }
func (readSlotBusy) Unwrap() error { return Refusal{Code: "busy"} }

type Frozen struct {
	Binding
	ID            string        `json:"id"`
	Version       int64         `json:"version"`
	Params        Object        `json:"params"`
	OriginalModel string        `json:"original_model,omitempty"`
	MergeEvidence MergeEvidence `json:"merge_evidence,omitempty"`
	ParamsHash    string        `json:"approved_params_hash"`
	Hash          string        `json:"approved_hash"`
	// A review loop statement also binds the released limits texts and any replaced models by role.
	Limits         *ReviewLoopLimits `json:"limits,omitempty"`
	OriginalModels *ReviewLoopModels `json:"original_models,omitempty"`
	// Directories are a loop's local directory identities, outside both hashes.
	Directories *ReviewLoopDirectories `json:"loop_directories,omitempty"`
}

// Freeze captures a proposal and trusted binding with no local evidence override. It is not authorization.
func Freeze(p Proposal, b Binding, selectedModel string) (Frozen, error) {
	return freezeApproval(p, b, selectedModel, "")
}

// Freeze captures this resolution, including local-only evidence, for the review ceremony.
func (r Resolved) Freeze(p Proposal, selectedModel string) (Frozen, error) {
	return freezeApproval(p, r.Binding, selectedModel, r.MergeEvidence)
}

func freezeApproval(p Proposal, b Binding, selectedModel string, evidence MergeEvidence) (Frozen, error) {
	return freezeSnapshot(p, b, selectedModel, evidence, false)
}

// Replay verifies historical Gmail hashes without applying today's stricter
// address rules. New approvals and dispatch still validate current syntax.
func freezeSnapshot(p Proposal, b Binding, selectedModel string, evidence MergeEvidence, replayGmail bool) (Frozen, error) {
	if !p.Approvable() {
		return Frozen{}, ErrTransition
	}
	if p.Type == ReviewLoop {
		return Frozen{}, Invalid("/type") // a loop statement is frozen only by FreezeReviewLoop
	}
	if !evidence.valid(p.Type) {
		return Frozen{}, Invalid("/merge_evidence")
	}
	if (evidence == MergeEvidenceBugbotRollup || evidence == MergeEvidenceBugbotReview || evidence == MergeEvidenceWriteTokenCheckRuns) && !p.WhenReady() {
		return Frozen{}, Invalid("/merge_evidence")
	}
	emailBinding := p.Type == GmailSend || p.Type == HubSpotDraft
	if !emailBinding && !label.matches(b.Account) || emailBinding && !validGmailAddress(b.Account, replayGmail) {
		return Frozen{}, Invalid("/account")
	}
	if p.Type.local() && b.Origin != "" || !p.Type.local() && !httpsOrigin.matches(b.Origin) {
		return Frozen{}, Invalid("/origin")
	}
	if err := validate(b.Destination, "/destination", destinationSchemas[p.Type]); err != nil {
		return Frozen{}, err
	}
	b.Destination = maps.Clone(b.Destination)
	f := Frozen{Binding: b, ID: p.ID, Version: p.Version, Params: cloneParams(p.Params), MergeEvidence: evidence}
	if p.Type != GmailSend {
		if err := p.Type.CheckParams(f.Params); err != nil {
			return Frozen{}, err
		}
	}
	if selectedModel != "" {
		if p.Type != Run || !paramsSchemas[Run]["model"].matches(selectedModel) {
			return Frozen{}, Invalid("/params/model")
		}
		if current := text(p.Params, "model"); current != selectedModel {
			if p.BeaconResume {
				return Frozen{}, Invalid("/params/model") // a resume keeps the interrupted run's model (DEC-89)
			}
			f.OriginalModel = current
			f.Params["model"] = selectedModel
		}
	}
	switch p.Type {
	case HubSpotDraft:
		if !p.HubSpot.valid(p.Request) || b.Account != p.HubSpot.Account || b.Origin != HubSpotOrigin || !maps.Equal(b.Destination, p.HubSpot.Destination(f.Params)) {
			return Frozen{}, Invalid("/destination")
		}
	case GmailSend:
		if !p.Gmail.valid(p.Request, replayGmail) || b.Account != p.Gmail.Account || b.Origin != GmailOrigin || !maps.Equal(b.Destination, p.Gmail.Destination(f.Params)) {
			return Frozen{}, Invalid("/destination")
		}
	case CommandPermit:
		if b.Destination["program"] != f.Params["program"] {
			return Frozen{}, Invalid("/destination/program")
		}
	case Rules:
		if b.Destination["base"] != f.Params["base"] {
			return Frozen{}, Invalid("/destination/base")
		}
	case Merge:
		if b.Destination["pr"] != f.Params["number"] || b.Destination["base"] != f.Params["base"] {
			return Frozen{}, Invalid("/destination")
		}
	case PRCreate:
		if b.Destination["head"] != f.Params["head"] || b.Destination["base"] != f.Params["base"] {
			return Frozen{}, Invalid("/destination")
		}
	case Post:
		if p.Slack != nil && p.Slack.Account != b.Account {
			return Frozen{}, Invalid("/account")
		}
		for _, k := range []string{"workspace", "channel", "thread_ts"} {
			if b.Destination[k] != f.Params[k] {
				return Frozen{}, Invalid("/destination/" + k)
			}
		}
	}
	var err error
	f.ParamsHash, err = paramsDigest(p.Type, f.Params, p.Salt)
	if err != nil {
		return Frozen{}, err
	}
	f.Hash, err = digest(Object{"id": p.ID, "type": string(p.Type), "params": f.Params, "origin": originValue(b.Origin),
		"account": b.Account, "destination": b.Destination, "salt": p.Salt})
	return f, err
}

func originValue(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func paramsDigest(action Action, params Object, salt string) (string, error) {
	return digest(Object{"type": string(action), "params": params, "salt": salt})
}
