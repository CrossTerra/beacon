package approval

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/egress"
)

const (
	PlaybookOrg         = "org"
	PlaybookEngineering = "role:engineering"
	PlaybookBatchMax    = 50
	playbookFYIMax      = 50
	// Allow 25 pairs of draft reads in a full batch, plus connection setup.
	PlaybookDraftTimeout = 60 * time.Second
	// Allow credential lookup plus the bounded claim POST, separately from draft reads.
	PlaybookClaimTimeout = 12 * time.Second
	playbookPath         = "/api/playbook"
	playbookEventsPath   = "/api/events"
	playbookQueuePath    = "/api/queue?limit=1&text=false&person="
	playbookActorPath    = "/api/actors/"
)

var (
	errPlaybook  = errors.New("playbook unavailable")
	playbookHash = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	// ErrPlaybookItemMismatch means the stored change would publish an item other than the one shown in the diff.
	ErrPlaybookItemMismatch = errors.New("playbook draft change.item does not match diff.after")
)

func PlaybookSubject(scope string) string {
	switch scope {
	case PlaybookOrg:
		return "signal:organization"
	case PlaybookEngineering:
		return "signal:role:engineering"
	default:
		return ""
	}
}

type PlaybookAsk struct {
	ID, Scope, Title, Proposer, Status string
}

type PlaybookFYI = ReleaseFYI

type PlaybookInbox struct {
	Asks      []PlaybookAsk      // oldest first, at most PlaybookBatchMax per scope
	FYIs      []PlaybookFYI      // oldest first, at most playbookFYIMax
	OwnDrafts []PlaybookOwnDraft // nil when the capability was not advertised at the start of the read
	MoreAsks  map[string]int
	MoreFYIs  int
	SignalURL string
}

type PlaybookRef struct {
	ID   string `json:"proposal"`
	Hash string `json:"proposal_sha256"`
}

func (r PlaybookRef) valid() bool { return ValidID(r.ID, "evt") && playbookHash.MatchString(r.Hash) }

type PlaybookItem struct {
	ID, Name, Category, Title, Summary, Where, Text string
	Version                                         int64
}

type PlaybookEvidence struct{ Event, Object, URL string }

type PlaybookDraft struct {
	ID, Scope, Proposer string
	Hash                string `json:"proposal_sha256"`
	Change              struct {
		ID, Op, Why, Session string
		OutsideDerived       *bool `json:"outside_derived"`
		Evidence, Sources    []PlaybookEvidence
	}
	Diff       struct{ Before, After *PlaybookItem }
	RawDiff    string              `json:"-"`
	Provenance *PlaybookProvenance `json:"-"`
}

// Signal assigns this on CLI imports. It is display-only, not part of the
// digest over subject, proposal, change and diff.
type PlaybookProvenance struct {
	Path, ContentSHA256 string
}

func playbookProvenance(v any) *PlaybookProvenance {
	o, ok := v.(Object)
	if !ok || o["via"] != "cli:playbook-propose" {
		return nil
	}
	path, _ := o["path"].(string)
	hash, _ := o["content_sha256"].(string)
	if path == "" || !playbookHash.MatchString("sha256:"+hash) {
		return nil
	}
	return &PlaybookProvenance{Path: path, ContentSHA256: hash}
}

func (d PlaybookDraft) Ref() PlaybookRef { return PlaybookRef{ID: d.ID, Hash: d.Hash} }
func (d PlaybookDraft) OutsideDerived() bool {
	return d.Change.OutsideDerived == nil || *d.Change.OutsideDerived
}

func parsePlaybookDraft(raw []byte, scope, id string) (PlaybookDraft, error) {
	var draft PlaybookDraft
	envelope, err := ParseObject(raw)
	if err != nil || envelope["id"] != id || envelope["scope"] != scope || envelope["disposition"] != nil {
		return PlaybookDraft{}, errPlaybook
	}
	diff, ok := envelope["diff"].(Object)
	_, before := diff["before"]
	_, after := diff["after"]
	if !ok || len(diff) != 2 || !before || !after {
		return PlaybookDraft{}, errPlaybook
	}
	change, ok := envelope["change"].(Object)
	if !ok {
		return PlaybookDraft{}, errPlaybook
	}
	// Project from the very same fields we hash below, not from a second
	// case-insensitive decode of the upstream envelope.
	projection, err := json.Marshal(Object{"id": id, "scope": scope, "proposer": envelope["proposer"],
		"proposal_sha256": envelope["proposal_sha256"], "change": envelope["change"], "diff": diff})
	if err != nil || json.Unmarshal(projection, &draft) != nil || !draft.Ref().valid() || !ValidID(draft.Proposer, "act") ||
		draft.Change.OutsideDerived == nil || draft.Change.Why == "" || len(draft.Change.Evidence) < 1 ||
		len(draft.Change.Evidence) > 20 || len(draft.Change.Sources) > 20 {
		return PlaybookDraft{}, errPlaybook
	}
	// Verify that Signal's claimed digest actually covers the exact data shown
	// in review, including the outside-source flag and base version.
	hash, err := digest(playbookProposalStatement(scope, id, change, diff))
	if err != nil || hash != draft.Hash {
		return PlaybookDraft{}, errPlaybook
	}
	item, err := Canonical(change["item"]) // a withdrawal omits item and has a null after
	if err != nil {
		return PlaybookDraft{}, errPlaybook
	}
	afterItem, err := Canonical(diff["after"])
	if err != nil {
		return PlaybookDraft{}, errPlaybook
	}
	if !bytes.Equal(item, afterItem) {
		return PlaybookDraft{}, ErrPlaybookItemMismatch
	}
	if !(draft.Change.Op == "set" && draft.Diff.After != nil || draft.Change.Op == "withdraw" && draft.Diff.Before != nil && draft.Diff.After == nil) {
		return PlaybookDraft{}, errPlaybook
	}
	b, err := Canonical(diff)
	if err != nil {
		return PlaybookDraft{}, errPlaybook
	}
	draft.RawDiff = string(b)
	draft.Provenance = playbookProvenance(envelope["provenance"])
	return draft, nil
}

func playbookProposalStatement(scope, id string, change, diff Object) Object {
	return Object{"subject": PlaybookSubject(scope), "proposal": id, "change": change, "diff": diff}
}

// FrozenPlaybookBatch has no general event or action dispatch path. Only the
// browser's dedicated WebAuthn ceremony can authorize sending its claim.
type FrozenPlaybookBatch struct {
	scope, hash string
	refs        []PlaybookRef
	sourcesRead bool
}

func (f FrozenPlaybookBatch) Scope() string       { return f.scope }
func (f FrozenPlaybookBatch) Hash() string        { return f.hash }
func (f FrozenPlaybookBatch) SourcesRead() bool   { return f.sourcesRead }
func (f FrozenPlaybookBatch) Refs() []PlaybookRef { return slices.Clone(f.refs) }

func FreezePlaybookBatch(scope string, drafts []PlaybookDraft, acknowledged map[string]bool) (FrozenPlaybookBatch, error) {
	if PlaybookSubject(scope) == "" || len(drafts) == 0 || len(drafts) > PlaybookBatchMax {
		return FrozenPlaybookBatch{}, errPlaybook
	}
	refs := make([]PlaybookRef, 0, len(drafts))
	ids, items := make(map[string]bool), make(map[string]bool)
	sourcesRead := false
	for _, d := range drafts {
		item := d.Change.ID
		if !d.Ref().valid() || d.Scope != scope || ids[d.ID] || item != "" && items[item] || d.OutsideDerived() && !acknowledged[d.ID] {
			return FrozenPlaybookBatch{}, errPlaybook
		}
		ids[d.ID], items[item] = true, true
		sourcesRead = sourcesRead || d.OutsideDerived()
		refs = append(refs, d.Ref())
	}
	slices.SortFunc(refs, func(a, b PlaybookRef) int { return strings.Compare(a.ID, b.ID) })
	b, err := Canonical(playbookBatchStatement(refs))
	if err != nil {
		return FrozenPlaybookBatch{}, errPlaybook
	}
	return FrozenPlaybookBatch{scope, fmt.Sprintf("sha256:%x", sha256.Sum256(b)), refs, sourcesRead}, nil
}

func playbookBatchStatement(refs []PlaybookRef) []any {
	statement := make([]any, 0, len(refs))
	for _, r := range refs {
		statement = append(statement, Object{"proposal": r.ID, "proposal_sha256": r.Hash})
	}
	return statement
}

const playbookEgressPrefix = "Beacon playbook: "
const playbookInboxRoute = "GET " + playbookQueuePath + "{id}"

// The request gate and credential-free listing share this exact inventory.
var playbookReviewRoutes = [...]string{
	playbookInboxRoute,
	"GET " + playbookPath,
	"GET /api/instructions/history",
	"GET /api/routine",
	"GET /api/log",
	"GET " + playbookActorPath + "{id}",
	"POST /api/playbook/fyi",
	"POST " + playbookEventsPath,
}

func declaredPlaybookRequest(method, path, person string) bool {
	base, _, _ := strings.Cut(path, "?")
	switch {
	case base == "/api/queue":
		if path != playbookQueuePath+person {
			return false
		}
		base = playbookQueuePath + "{id}"
	case strings.HasPrefix(base, playbookActorPath):
		if path != base || !ValidID(strings.TrimPrefix(base, playbookActorPath), "act") {
			return false
		}
		base = playbookActorPath + "{id}"
	case base == playbookEventsPath:
		if path != base {
			return false
		}
	}
	return slices.Contains(playbookReviewRoutes[:], method+" "+base)
}

// PlaybookEgress is used by the client and the credential-free egress listing.
func PlaybookEgress(origin string) (egress.Host, error) {
	host, err := RecordEgress(origin)
	if err == nil {
		host = host.WithRoutes("Beacon playbook", playbookReviewRoutes[:])
		host.Purpose = playbookEgressPrefix + strings.Replace(strings.Join(host.Routes, "; "), playbookInboxRoute, playbookInboxRoute+" (draft asks, own drafts and unread release FYIs)", 1)
	}
	return host, err
}

type SignalPlaybook struct {
	origin, person string
	authorize      func(http.Header)
	client         *http.Client
}

func NewSignalPlaybook(origin, person string, authorize func(http.Header)) (*SignalPlaybook, error) {
	host, err := PlaybookEgress(origin)
	if err != nil || !ValidID(person, "act") || authorize == nil {
		return nil, errPlaybook
	}
	return &SignalPlaybook{origin, person, authorize, signalSingleRequestClient(host)}, nil
}

func (c *SignalPlaybook) Close() { c.client.CloseIdleConnections() }

func (c *SignalPlaybook) request(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	if !declaredPlaybookRequest(method, path, c.person) {
		return nil, errPlaybook
	}
	r, err := http.NewRequestWithContext(ctx, method, c.origin+path, bytes.NewReader(body))
	if err != nil || ctx.Err() != nil {
		return nil, errPlaybook
	}
	r.GetBody = nil // no replay, including after an ambiguous reply
	r.Header.Set("User-Agent", signalAppUserAgent())
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	c.authorize(r.Header)
	return c.client.Do(r)
}

func (c *SignalPlaybook) read(ctx context.Context, path string, limit int64) ([]byte, error) {
	res, err := c.request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, errPlaybook
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errPlaybook
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errPlaybook
	}
	return b, nil
}

func (c *SignalPlaybook) Inbox(ctx context.Context) (PlaybookInbox, error) {
	if err := capabilityPolicy(ctx).Gate.Require("playbook_inbox"); err != nil {
		return PlaybookInbox{}, playbookInboxFailure{stage: "client", field: "capability", capability: err}
	}
	dispositions := playbookDispositionsAvailable(ctx)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if c == nil || c.client == nil || c.authorize == nil {
		return PlaybookInbox{}, ErrPlaybookInboxClient
	}
	res, err := c.request(ctx, http.MethodGet, playbookQueuePath+c.person, nil)
	if err != nil {
		if err == errPlaybook && ctx.Err() == nil {
			return PlaybookInbox{}, ErrPlaybookInboxClient
		}
		return PlaybookInbox{}, playbookInboxIOError(ctx, err, 0)
	}
	defer res.Body.Close()
	status := res.StatusCode
	if status != http.StatusOK {
		if status == http.StatusNotFound {
			capabilityPolicy(ctx).Observe404("playbook_inbox")
		}
		return PlaybookInbox{}, playbookInboxFailure{stage: "http", status: status}
	}
	const limit = 16 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if len(b) > limit {
		return PlaybookInbox{}, playbookInboxFailure{stage: "size", status: status}
	}
	if err != nil || ctx.Err() != nil {
		return PlaybookInbox{}, playbookInboxIOError(ctx, err, status)
	}
	fail := func(stage, field string) (PlaybookInbox, error) {
		return PlaybookInbox{}, playbookInboxFailure{stage: stage, field: field, status: status}
	}
	var result struct {
		Person struct{ ID string }
		Asks   []PlaybookAsk   `json:"playbook_asks"`
		FYIs   []PlaybookFYI   `json:"playbook_fyis"`
		Own    json.RawMessage `json:"playbook_drafts"`
	}
	if err := json.Unmarshal(b, &result); err != nil {
		var wrongType *json.UnmarshalTypeError
		if errors.As(err, &wrongType) {
			name, nested, _ := strings.Cut(wrongType.Field, ".")
			switch name {
			case "Person":
				return fail("person", "person")
			case "playbook_asks":
				if nested != "" {
					return fail("ask", "playbook_asks")
				}
				return fail("arrays", "playbook_asks")
			case "playbook_fyis":
				if nested != "" {
					return fail("fyi", "playbook_fyis")
				}
				return fail("arrays", "playbook_fyis")
			}
		}
		return fail("json", "")
	}
	if result.Person.ID != c.person {
		return fail("person", "person")
	}
	if result.Asks == nil {
		return fail("arrays", "playbook_asks")
	}
	if result.FYIs == nil {
		return fail("arrays", "playbook_fyis")
	}
	// Signal sends asks newest first and FYIs oldest first. Validate even the
	// entries that won't be shown; clipping must not bypass inbox checks.
	slices.Reverse(result.Asks)
	inbox := PlaybookInbox{MoreAsks: make(map[string]int), SignalURL: c.origin}
	if dispositions {
		inbox.OwnDrafts, err = parsePlaybookOwnDrafts(result.Own)
		if err != nil {
			return fail("own_drafts", "playbook_drafts")
		}
	}
	seen, counts := make(map[string]bool), make(map[string]int)
	for _, a := range result.Asks {
		if !ValidID(a.ID, "evt") || !ValidID(a.Proposer, "act") || PlaybookSubject(a.Scope) == "" ||
			seen[a.ID] || a.Status != "proposed, not a rule" {
			return fail("ask", "playbook_asks")
		}
		seen[a.ID] = true
		counts[a.Scope]++
		if counts[a.Scope] > PlaybookBatchMax {
			inbox.MoreAsks[a.Scope]++
			continue
		}
		a.Title = limitQuestionText(a.Title, 64)
		inbox.Asks = append(inbox.Asks, a)
	}
	for _, f := range result.FYIs {
		if !f.Valid() || seen[f.ID] {
			return fail("fyi", "playbook_fyis")
		}
		seen[f.ID] = true
	}
	inbox.FYIs = slices.Clone(result.FYIs[:min(len(result.FYIs), playbookFYIMax)])
	inbox.MoreFYIs = len(result.FYIs) - len(inbox.FYIs)
	return inbox, nil
}

// Drafts reads the validated IDs in one scope within a shared deadline.
// The service supplies two slots shared across batches. Successful drafts are
// returned in input order; a non-nil error makes the result display-only.
func (c *SignalPlaybook) Drafts(ctx context.Context, scope string, ids []string, slots chan struct{}) ([]PlaybookDraft, error) {
	if err := capabilityPolicy(ctx).Gate.Require("playbook_drafts"); err != nil {
		return nil, err
	}
	if PlaybookSubject(scope) == "" || len(ids) < 1 || len(ids) > PlaybookBatchMax {
		return nil, errPlaybook
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !ValidID(id, "evt") || seen[id] {
			return nil, errPlaybook
		}
		seen[id] = true
	}
	ctx, cancel := context.WithTimeout(ctx, PlaybookDraftTimeout)
	defer cancel()
	drafts := make([]PlaybookDraft, len(ids))
	errs := make([]error, len(ids))
	workers := min(2, len(ids))
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := worker; i < len(ids) && ctx.Err() == nil; i += workers {
				drafts[i], errs[i] = c.readDraft(ctx, scope, ids[i], slots)
			}
		}()
	}
	wg.Wait()
	drafts = slices.DeleteFunc(drafts, func(d PlaybookDraft) bool { return d.ID == "" })
	return drafts, errors.Join(append(errs, ctx.Err())...)
}

func (c *SignalPlaybook) readDraft(ctx context.Context, scope, id string, slots chan struct{}) (PlaybookDraft, error) {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return PlaybookDraft{}, ctx.Err()
	}
	policy := capabilityPolicy(ctx)
	if err := policy.Gate.Require("playbook_drafts"); err != nil {
		return PlaybookDraft{}, err
	}
	query := url.Values{"scope": {scope}, "proposal": {id}}
	b, err := c.read(ctx, playbookPath+"?"+query.Encode(), 256<<10)
	if err != nil {
		return PlaybookDraft{}, err
	}
	draft, err := parsePlaybookDraft(b, scope, id)
	if policy.Gate.Require("playbook_provenance") != nil {
		draft.Provenance = nil
	}
	return draft, err
}

type PlaybookSendResult uint8

const (
	PlaybookNotSent PlaybookSendResult = iota
	PlaybookUnconfirmed
	PlaybookPublished
	PlaybookConflict
	PlaybookRefused
	PlaybookDraftChanged
	PlaybookDecided
)

func (c *SignalPlaybook) Confirm(ctx context.Context, f FrozenPlaybookBatch, credential []byte, at time.Time) PlaybookSendResult {
	if capabilityPolicy(ctx).Gate.Require("playbook_batch") != nil {
		return PlaybookNotSent
	}
	subject := PlaybookSubject(f.scope)
	if subject == "" || len(f.refs) < 1 || !playbookHash.MatchString(f.hash) || len(credential) == 0 || at.IsZero() {
		return PlaybookNotSent
	}
	assertion := claimAssertion(credential, at)
	assertion["batch_sha256"], assertion["sources_read"] = f.hash, f.sourcesRead
	b, err := json.Marshal(Object{
		"subject": subject, "type": "instruction.set", "key": "beacon:playbook:" + nonce(),
		"metadata": Object{"proposals": f.refs, "via": "approval_app", "assertion": assertion},
	})
	if err != nil {
		return PlaybookNotSent
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := c.request(ctx, http.MethodPost, playbookEventsPath, b)
	if err != nil {
		if err == errPlaybook { // request construction or cancellation before handing it to the transport
			return PlaybookNotSent
		}
		return PlaybookUnconfirmed
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusCreated:
		return PlaybookPublished
	case res.StatusCode == http.StatusConflict:
		return PlaybookConflict
	case res.StatusCode == http.StatusNotFound:
		capabilityPolicy(ctx).Observe404("playbook_batch")
		return PlaybookRefused
	case res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests:
		return PlaybookUnconfirmed
	default:
		return PlaybookRefused
	}
}
