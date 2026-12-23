package actionexec

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/github"
	"github.com/CrossTerra/beacon/internal/google"
	"github.com/CrossTerra/beacon/internal/jira"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/seal"
	"github.com/CrossTerra/beacon/internal/slack"
	"github.com/CrossTerra/beacon/internal/source"
)

type rulesHandler struct {
	dir        string
	prep       localstate.SignalPreparation
	now        func() time.Time
	supervised func() bool // whether the service has submitted a collector job
	resolve    sync.Mutex
	mcpBaseKey [32]byte
}

func (s *SignalSettings) RulesHandler(dir string, now func() time.Time, supervised func() bool) Handler {
	if !s.Paired() {
		return nil
	}
	h := &rulesHandler{dir: dir, prep: *s.prepared, now: now, supervised: supervised}
	rand.Read(h.mcpBaseKey[:]) // Go 1.24 guarantees a full read or terminates the process.
	return h
}

// RecoverCollector prepares the paired collector before scheduling its job. It
// can wait for enrollment without holding the journal or delaying approvals.
func (s *SignalSettings) RecoverCollector(ctx context.Context, dir string) (ready, cleanupFailed bool, err error) {
	lock, err := localstate.WaitCollectorSetup(ctx, dir)
	if err != nil {
		return false, false, err
	}
	defer lock.Close()
	if err := ctx.Err(); err != nil {
		return false, false, err
	}
	c, cleanupFailed, err := localstate.PreparePairedCollector(dir, *s.prepared)
	return err == nil && c != nil && c.Mode == config.Send, cleanupFailed, err
}

// RulesBase identifies the exact current rules bytes and the canonical private list.
// The zero byte separates the YAML from JSON, which never has a raw zero byte.
func RulesBase(body []byte, list seal.OwnerList) (string, error) {
	private, err := approval.RulesPrivateJSON(list)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(body)
	h.Write([]byte{0})
	h.Write(private)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (h *rulesHandler) load() (*config.Config, []byte, error) {
	c, body, err := localstate.LoadPairedCollector(h.dir, h.prep)
	if errors.Is(err, localstate.ErrPairedRulesPending) {
		return nil, nil, approval.Refusal{Code: "rules_pending", Detail: localstate.ErrPairedRulesPending.Error()}
	}
	if errors.Is(err, localstate.ErrPairedRulesChanged) {
		return nil, nil, approval.Refusal{Code: "rules_changed", Detail: err.Error()}
	}
	if err != nil || c.Mode != config.Send {
		return nil, nil, approval.Refusal{Code: "collector_unavailable", Detail: "An accepted paired collector is required."}
	}
	return c, body, nil
}

func checkRulesBase(c *config.Config, body []byte, expected any) error {
	base, err := RulesBase(body, c.Seal.Owner)
	if err != nil || base != expected {
		return approval.Refusal{Code: "base_changed", Detail: "The rules or private list changed. Start a new proposal from the current version."}
	}
	return nil
}

func proposedRules(params approval.Object) ([]byte, seal.OwnerList, *rules.File, error) {
	var list seal.OwnerList
	if err := approval.Rules.CheckParams(params); err != nil {
		return nil, list, nil, err
	}
	list, err := approval.ParseRulesPrivate(params["private"].(string))
	if err != nil {
		return nil, list, nil, approval.Refusal{Code: "private_list_invalid", Detail: "The private list is invalid. Check its words, senders and labels."}
	}
	body := []byte(params["rules"].(string))
	f, err := rules.Parse(body)
	if err != nil {
		return nil, list, nil, approval.Refusal{Code: "rules_invalid", Detail: "Beacon could not parse the proposed rules YAML."}
	}
	return body, list, f, nil
}

func checkRulesForSources(c *config.Config, f *rules.File) error {
	sources := make(map[string]rules.Source, len(c.Sources))
	for _, s := range c.Sources {
		name := s.SourceName()
		var meta rules.Source
		switch s.Kind {
		case "github":
			meta.Fields, meta.StateFields = github.Fields, github.StateFields
		case "jira":
			meta.Fields, meta.StateFields = jira.Fields, jira.StateFields
		case "gmail":
			meta.Fields, meta.StateFields, meta.Personal = google.GmailFields, google.GmailStateFields, rules.PersonalAll
		case "calendar":
			meta.Fields, meta.StateFields, meta.Personal = google.CalendarFields, google.CalendarStateFields, rules.PersonalAll
		case "drive":
			meta.Fields, meta.StateFields, meta.Personal = google.DriveFields, google.DriveStateFields, rules.PersonalAll
		case "slack":
			meta.Fields, meta.StateFields, meta.Personal = slack.Fields, slack.StateFields, rules.PersonalSome
			meta.PersonalField, meta.PersonalValues = "channel_type", slack.PersonalKinds
		case "fixture":
			fixture, err := source.LoadFixture(c.Resolve(s.Path))
			if err != nil {
				return approval.Refusal{Code: "collector_unavailable"}
			}
			name, meta.Fields, meta.StateFields, meta.Personal = fixture.Name(), fixture.Fields(), fixture.StateFields(), rules.PersonalMaybe
		default:
			return approval.Refusal{Code: "collector_unavailable"}
		}
		meta.Identity = c.Person.Identities[name] != ""
		sources[name] = meta
	}
	for _, problem := range f.Check(sources) {
		if problem.Error() {
			return approval.Refusal{Code: "rules_invalid", Detail: problem.String()}
		}
	}
	return nil
}

func gmailRulesRefusal(err error) error {
	if errors.Is(err, localstate.ErrPairedGmailHeadersOnly) {
		return approval.Refusal{Code: "gmail_headers_only", Detail: err.Error()}
	} else if err != nil {
		return approval.Refusal{Code: "private_list_invalid", Detail: err.Error()}
	}
	return nil
}

// CheckPairedRules checks rules and a private list (in c) against the paired collector's sources and Gmail consent.
// It refuses with an approval.Refusal whose Detail explains why.
func CheckPairedRules(c *config.Config, f *rules.File) error { return checkProposedRules(c, f) }

func checkProposedRules(c *config.Config, f *rules.File) error {
	if err := checkRulesForSources(c, f); err != nil {
		return err
	}
	return gmailRulesRefusal(localstate.CheckPairedGmailRules(c, f))
}

func (h *rulesHandler) Resolve(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	if p.Type != approval.Rules {
		return approval.Resolved{}, approval.ErrTransition
	}
	if !h.resolve.TryLock() {
		return approval.Resolved{}, approval.Refusal{Code: "busy"}
	}
	defer h.resolve.Unlock()
	if err := ctx.Err(); err != nil {
		return approval.Resolved{}, err
	}
	c, current, err := h.load()
	if err != nil {
		return approval.Resolved{}, err
	}
	if err := checkRulesBase(c, current, p.Params["base"]); err != nil {
		return approval.Resolved{}, err
	}
	body, list, next, err := proposedRules(p.Params)
	if err != nil {
		return approval.Resolved{}, err
	}
	candidate := *c
	candidate.Seal.Owner = list
	if err := checkProposedRules(&candidate, next); err != nil {
		return approval.Resolved{}, err
	}
	base, err := RulesBase(body, list)
	if err != nil {
		return approval.Resolved{}, err
	}
	if base == p.Params["base"] && c.RulesSHA256 != "" {
		return approval.Resolved{}, approval.Refusal{Code: "no_rules_change", Detail: "The rules and private list are already in use."}
	}
	before, err := rules.Parse(current)
	if err != nil {
		return approval.Resolved{}, approval.Refusal{Code: "collector_unavailable", Detail: "Beacon could not read the current sending rules."}
	}
	described := rules.Describe(before, next, c.Seal.Owner, list)
	described.AddUnchangedSummary()
	diff := approval.RulesReview{Changes: described.Changes, Widens: described.Widens, PrivateChanges: described.PrivateChanges}
	diff.PrivateBefore = privateCounts(c.Seal.Owner)
	diff.PrivateAfter = privateCounts(list)
	if h.supervised != nil && h.supervised() {
		diff.Application = "The collector will reload on its next pass. The approval service stays running."
	} else {
		diff.Application = "Applies at next start."
	}
	return approval.Resolved{Binding: approval.Binding{Account: h.prep.Person,
		Destination: approval.Object{"collector": "signal-collector", "base": p.Params["base"]}},
		AccountLabel: "@" + h.prep.Handle, DestinationLabel: "Paired collector on this machine", RulesReview: &diff}, nil
}

func privateCounts(list seal.OwnerList) *approval.PrivateListCounts {
	return &approval.PrivateListCounts{Words: len(list.Words), Senders: len(list.Senders), Labels: len(list.Labels)}
}

func (h *rulesHandler) Unlock(f *approval.Frozen, key []byte) (keychain.Secret, error) {
	if len(key) != 32 || !h.matches(f) {
		return keychain.Secret{}, approval.ErrStale
	}
	return keychain.Secret{}, nil
}

func (h *rulesHandler) matches(f *approval.Frozen) bool {
	return f != nil && f.Origin == "" && f.Account == h.prep.Person && approval.Rules.CheckParams(f.Params) == nil &&
		len(f.Destination) == 2 && f.Destination["collector"] == "signal-collector" && f.Destination["base"] == f.Params["base"]
}

func (h *rulesHandler) Run(ctx context.Context, j *approval.Journal, v approval.View, token keychain.Secret) error {
	if v.Type != approval.Rules || v.WindowSequence != 0 || !token.Empty() || !h.matches(v.Frozen) {
		return approval.ErrTransition
	}
	if ctx.Err() != nil || !j.MayDispatch(v.ID) {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	lock, err := localstate.LockCollectorSetup(h.dir)
	if err != nil {
		return j.DeferRulesForLock(v.ID, h.now())
	}
	defer lock.Close()
	return h.runLocked(ctx, j, v)
}

// runLocked rechecks the same frozen base on an initial or deferred start.
func (h *rulesHandler) runLocked(ctx context.Context, j *approval.Journal, v approval.View) error {
	fail := func(code string) error {
		return j.FailUnclaimed(v.ID, approval.Result{ConfirmedBy: "pre_dispatch", Error: code}, h.now())
	}
	c, current, err := h.load()
	if err != nil {
		return fail(rulesRefusalCode(err))
	}
	if err := checkRulesBase(c, current, v.Frozen.Params["base"]); err != nil {
		return fail("base_changed")
	}
	body, list, f, err := proposedRules(v.Frozen.Params)
	if err != nil {
		return fail(rulesRefusalCode(err))
	}
	c.Seal.Owner = list
	if err := checkProposedRules(c, f); err != nil {
		return fail(rulesRefusalCode(err))
	}
	if ctx.Err() != nil || !j.ClaimDispatch(v.ID) {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	if err := localstate.WritePairedCollector(h.dir, h.prep, c, body); err != nil {
		// The config rename might have committed. Never try the write again.
		return j.Unknown(v.ID, "rules_write_unconfirmed", h.now())
	}
	return j.SetResult(v.ID, h.applied("reply"), h.now())
}

func rulesRefusalCode(err error) string {
	var r approval.Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return "rules_invalid"
}

func (h *rulesHandler) applied(by string) approval.Result {
	text := "Rules saved. Applies at next start."
	if h.supervised != nil && h.supervised() {
		text = "Rules saved. The collector will reload on its next pass."
	}
	return approval.Result{ConfirmedBy: by, Text: text}
}

func (h *rulesHandler) Due(v approval.View) bool { return v.Status == "outcome_unknown" }

func (h *rulesHandler) Reconcile(ctx context.Context, j *approval.Journal, id string) error {
	v, _, err := j.Get(id, h.now())
	if err != nil {
		return err
	}
	if ctx.Err() != nil || v.Type != approval.Rules || v.Status != "outcome_unknown" || !h.matches(v.Frozen) {
		return nil
	}
	lock, err := localstate.LockCollectorSetup(h.dir)
	if err != nil {
		return nil
	}
	defer lock.Close()
	if v.RulesWaitingForLock {
		if ctx.Err() != nil {
			return nil
		}
		resumed, err := j.ResumeRulesAfterLock(v.ID, h.now())
		if errors.Is(err, approval.ErrTransition) {
			return nil // another read-back settled it, or shutdown has begun
		}
		if err != nil {
			return err
		}
		// Cancellation of a read-back request must not consume the retry. From
		// this point the journal's stopping/one-shot check gates the local write.
		return h.runLocked(context.WithoutCancel(ctx), j, resumed)
	}
	body, list, _, err := proposedRules(v.Frozen.Params)
	if err != nil {
		return nil
	}
	want, err := RulesBase(body, list)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(body)
	approvedPin := hex.EncodeToString(sum[:])
	c, current, err := localstate.RecoverPairedCollector(h.dir, h.prep, func(c *config.Config) bool {
		// Finish only the exact committed rules AND private list for this action.
		// The recovery code separately verifies the stage's bytes before renaming it.
		return c.Mode == config.Send && c.RulesSHA256 == approvedPin && checkRulesBase(c, body, want) == nil
	})
	if err != nil || c.Mode != config.Send {
		return nil // unreadable or unverified policy is not proof of failure
	}
	result := approval.Result{ConfirmedBy: "read_back", Error: "not_applied"}
	if c.RulesSHA256 != "" && checkRulesBase(c, current, want) == nil {
		if approval.FlushDirectory(filepath.Dir(c.Path)) != nil {
			return nil
		}
		result = h.applied("read_back")
	}
	err = j.SetResult(id, result, h.now())
	if errors.Is(err, approval.ErrTransition) {
		return nil // another read-back settled it while this one waited
	}
	return err
}
