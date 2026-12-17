package review

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

type field struct{ Key, Value string }
type modelOption struct {
	Name     string
	Selected bool
}

type detail struct {
	approval.View
	Fields, Destination          []field
	Exact, CSRF                  string
	SlackPreview                 *slackPreview
	ShowFrozen, Review, ReadBack bool
	Models                       []modelOption
	CanStop                      bool
	WindowControls               pendingWindowControls
	UnderWindow                  bool
	LatestOutput                 *latestOutput
	RefreshOutput                bool
	PRURL                        string
	DraftURL                     string
	FromList                     bool
	Loop                         *loopStatement
	LoopModels                   []loopModelChoice
	Command                      *commandView
	ClickAllow                   bool   // approve-all is open and this passkey session may allow the permit once
	FinalRefusal                 string // why approving cannot help: the explanation of a final refusal
}

// WriteTokenBugbot reports a merge wait whose Bugbot result is read only with the write token.
func (d detail) WriteTokenBugbot() bool {
	return d.WhenReady() && d.Frozen != nil && d.Frozen.MergeEvidence == approval.MergeEvidenceWriteTokenCheckRuns
}

// WaitingOnBugbot reports a write-token wait that has not yet read a completed Bugbot run.
func (d detail) WaitingOnBugbot() bool { return approval.WaitingOnWriteTokenBugbot(d.View) }

func (s *Site) detail(w http.ResponseWriter, r *http.Request, sess session, at time.Time) {
	ref, ok := strings.CutPrefix(r.URL.Path, "/p/")
	id, extra, more := strings.Cut(ref, "/")
	if !ok || !approval.ValidID(id, "apr") || more && extra != "frozen" {
		http.NotFound(w, r)
		return
	}
	s.renderDetail(w, r, sess, at, id, more, http.StatusOK, "")
}

func (s *Site) renderDetail(w http.ResponseWriter, r *http.Request, sess session, at time.Time, id string, more bool, status int, retryRefused string) {
	v, _, err := s.journal.Get(id, at)
	if errors.Is(err, approval.ErrNotFound) || err == nil && more && v.Frozen == nil {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "journal unavailable", http.StatusServiceUnavailable)
		return
	}
	if v.Type == approval.Rules && sess.Kind != viaPasskey {
		s.showSignIn(w, r, http.StatusUnauthorized, "/p/"+id, false)
		return
	}
	model, err := s.proposalDetail(v, sess, at, more)
	if err != nil {
		http.Error(w, "parameters unavailable", http.StatusServiceUnavailable)
		return
	}
	if retryRefused != "" {
		model.WindowControls.Retry, model.WindowControls.RetryRefused = false, retryRefused
	}
	if !more {
		model.LatestOutput = s.latestRunOutput(v, r.Method == http.MethodGet)
		model.RefreshOutput = r.Method == http.MethodGet && model.LatestOutput != nil && model.LatestOutput.Active
	}
	render(w, "proposal", status, model)
}

// proposalDetail builds the journal-only view shared by the page and pending row.
// Callers must check the session's access to private rules first.
func (s *Site) proposalDetail(v approval.View, sess session, at time.Time, more bool) (detail, error) {
	model := detail{View: v, ShowFrozen: more, CSRF: sess.csrf, Review: v.IndividuallyApprovable() && s.supports(v.Type),
		ReadBack: v.Status == "outcome_unknown" && s.canReadBack(v.Type) && v.ReadBackAllowed(),
		CanStop:  stoppableRun(v) && s.actions.CanStopRun != nil && s.actions.CanStopRun(v.ID)}
	model.UnderWindow = v.WindowSequence != 0
	if v.Type == approval.PRCreate && v.Status == "executed" && v.Outcome != nil && v.Frozen != nil {
		model.PRURL = approval.GitHubPRURL(v.Outcome.Native, v.Frozen.Origin)
	}
	if v.Type == approval.HubSpotDraft && v.HubSpot != nil && v.Outcome != nil {
		model.DraftURL = approval.HubSpotDraftURL(v.HubSpot.UIDomain, v.HubSpot.Portal, approval.HubSpotDraftID(v.Outcome.Native))
	}
	if v.Status == "pending" {
		model.WindowControls = s.windowControls(v.ID, at, sess)
		model.Review = model.Review && !model.WindowControls.Covered
		if v.Type == approval.Run && approval.IsFinalRunRefusal(v.WindowPreflightCode) {
			// Approving cannot help a run whose last check found a final refusal.
			model.Review = false
			model.FinalRefusal = approval.PreflightExplanation(v.WindowPreflightCode)
		}
	}
	if v.Status == approval.RunRefused {
		model.FinalRefusal = approval.PreflightExplanation(v.TransitionReason)
	}
	// A run Beacon proposed to resume keeps the interrupted run's model (DEC-89).
	if model.Review && v.Type == approval.Run && !v.BeaconResume && len(s.actions.RunModels) != 0 {
		proposed, _ := v.Params["model"].(string)
		if !slices.Contains(s.actions.RunModels, proposed) {
			model.Models = append(model.Models, modelOption{proposed, true}) // do not silently select a different model
		}
		for _, name := range s.actions.RunModels {
			model.Models = append(model.Models, modelOption{name, name == proposed})
		}
	}
	if v.Type == approval.ReviewLoop {
		frozen := v.Frozen
		if !more {
			frozen = nil
		}
		model.Loop = loopView(v.Params, frozen)
		if model.Review && v.Status == "pending" {
			model.LoopModels = s.loopModels(v) // a reapproval offers the persisted pair unchanged
		}
	}
	params := v.Params
	if more {
		params = v.Frozen.Params
		model.Destination = fields(v.Frozen.Destination)
	}
	b, err := approval.Canonical(params)
	if err != nil {
		return detail{}, err
	}
	model.Exact, model.Fields = string(b), fields(params)
	model.SlackPreview = slackDraft(v.Type, params)
	if v.Type == approval.CommandPermit {
		model.Command = commandDisplay(params)
		model.ClickAllow = v.Status == "pending" && s.permitClickWindow(sess, at) > 0
	}
	return model, nil
}

func fields(o approval.Object) []field {
	out := make([]field, 0, len(o))
	for _, key := range slices.Sorted(maps.Keys(o)) {
		value, ok := o[key].(string)
		if !ok {
			b, _ := approval.Canonical(o[key])
			value = string(b)
		}
		out = append(out, field{key, value})
	}
	return out
}

func actionName(a approval.Action) string {
	switch a {
	case approval.Merge:
		return "Merge a pull request"
	case approval.PRCreate:
		return "Open a pull request"
	case approval.Post:
		return "Post a Slack message"
	case approval.GmailSend:
		return "Send through Gmail"
	case approval.HubSpotDraft:
		return "Create a HubSpot email draft"
	case approval.Run:
		return "Run an agent"
	case approval.ReviewLoop:
		return "Run a review loop"
	case approval.Rules:
		return "Change what Beacon sends"
	case approval.CommandPermit:
		return "Allow a command"
	case approval.WorkLoop:
		return "Start the work loop"
	default:
		return "Proposal"
	}
}

// Like the Swift desk, surface invisible formatting and bidi controls instead of letting them change
// the way the text is read. Keep newlines and tabs. This is for display only, not for hashes or storage.
func visibleText(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	for _, r := range s {
		if r != '\n' && r != '\t' && approval.HiddenDisplayRune(r) {
			fmt.Fprintf(&out, "⟨U+%04X⟩", r)
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}
