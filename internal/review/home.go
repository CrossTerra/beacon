package review

import (
	"errors"
	"net/http"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/service"
)

func (s *Site) SetMergeLabels(labels *approval.MergeLabels) { s.mergeLabels = labels }

// SetQuestions sets a memory-only snapshot reader before serving. Only the
// signed-in home page and answer preparation read it; neither polls Signal.
func (s *Site) SetQuestions(snapshot func() ([]approval.OpenQuestion, bool)) { s.questions = snapshot }
func (s *Site) SetQuestionCapability(g approval.CapabilityGate)              { s.questionCapability = g }

// heldItems reads the hold queue's counts from the collector's last pass record at the location selected at
// startup. Nil with no error means there is no collector record or it has not counted yet.
func (s *Site) heldItems() (*service.Held, error) {
	if s.sentSource.Dir == "" {
		return nil, nil
	}
	pass, err := service.ReadPass(s.sentSource.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return pass.Held, nil
}

type questionCard struct {
	approval.OpenQuestion
	CSRF    string
	CanEdit bool
}

func (c questionCard) Version() string { return questionVersion(c.OpenQuestion) }

func (s *Site) home(w http.ResponseWriter, r *http.Request, sess session, at time.Time) {
	before, ok := parseFeedCursor(r.URL.RawQuery)
	if !ok {
		http.NotFound(w, r)
		return
	}
	snapshot, err := s.journal.Incoming(at)
	if err != nil {
		http.Error(w, "journal unavailable", http.StatusServiceUnavailable)
		return
	}
	if before.watermark > snapshot.LastSeq {
		http.NotFound(w, r)
		return
	}
	model := struct {
		Rows                  []pendingRow
		Unavailable           []sourceFailure
		PlaybookConfigured    bool
		OwnDrafts             bool
		PlaybookInbox         approval.PlaybookInbox
		Personal              personalCards
		Unknown               []feedRow
		ActiveRuns            []feedRow
		CSRF                  string
		Live, Settings, Batch bool
		Feed                  []feedRow
		OlderPage             bool
		NextBefore            string
		ApproveAll            *windowBar
	}{CSRF: sess.csrf, Live: s.actions.Approve != nil, Settings: s.hasSettings(), OlderPage: before.seq != 0, Personal: s.personalCards(sess)}
	if s.questions != nil {
		questions, available := s.questions()
		var missing, answerMissing string
		if s.questionCapability != nil {
			caps := s.questionCapability()
			missing, answerMissing = caps.MissingFor("questions"), caps.MissingFor("question_answer")
		}
		if !available || missing != "" {
			model.Unavailable = append(model.Unavailable, sourceFailure{"agent questions", missing})
		} else {
			for _, q := range questions {
				model.Rows = append(model.Rows, questionRow(questionCard{q, sess.csrf, answerMissing == "" && s.sendAnswer != nil && sess.Kind == viaPasskey && q.Answerable}, at))
			}
			if len(questions) > 0 && answerMissing != "" {
				model.Unavailable = append(model.Unavailable, sourceFailure{"answering in Beacon", answerMissing})
			}
		}
	}
	if s.playbook != nil {
		model.PlaybookConfigured = true
		inbox, available := s.playbook.Inbox()
		if missing := s.playbook.missing("playbook_inbox"); !available || missing != "" {
			model.Unavailable = append(model.Unavailable, sourceFailure{"playbook drafts and FYIs", missing})
		} else {
			model.PlaybookInbox = inbox
			dispositions := s.playbook.dispositions(inbox)
			model.OwnDrafts = dispositions && len(inbox.OwnDrafts) != 0
			for _, ask := range inbox.Asks {
				model.Rows = append(model.Rows, draftRow(ask, at, dispositions))
			}
		}
	}
	if model.Personal.Unavailable {
		model.Unavailable = append(model.Unavailable, sourceFailure{Name: "personal restrictions"})
	}
	for _, stem := range model.Personal.Waiting {
		model.Rows = append(model.Rows, restrictionRow(stem, s.personal.Handle, s.personal.Origin, sess.csrf, model.Personal.CanChange))
	}
	if j, ok := s.journal.(interface {
		BlockedDelivery() (approval.BlockedDelivery, bool)
	}); ok {
		if blocked, stopped := j.BlockedDelivery(); stopped {
			model.Rows = append(model.Rows, deliveryRow(blocked, at))
		}
	}
	if held, err := s.heldItems(); err != nil {
		model.Unavailable = append(model.Unavailable, sourceFailure{Name: "held items"})
	} else if held != nil && held.Items > 0 {
		model.Rows = append(model.Rows, heldRow(*held))
	}
	var githubOrigin string
	for _, target := range s.actions.Targets {
		if target.Service == "github" || target.Slot == "github-read" {
			githubOrigin = target.Origin
			break
		}
	}
	// Partition standing rows before pagination. Display order does not affect
	// the order /freeze reads or binds a batch in the journal.
	incoming := snapshot.Items[:0]
	labels := s.mergeLabels.Snapshot()
	windowCandidates := 0
	for _, item := range snapshot.Items {
		labels.Apply(&item, at)
		if item.Run != nil {
			if item.Run.Running() {
				row := makeFeedRow(item, at, githubOrigin)
				model.ActiveRuns = append(model.ActiveRuns, row)
				continue
			}
		}
		if item.Changed.State == "outcome_unknown" && item.Type != approval.Run && s.actions.ReadBack != nil {
			model.Unknown = append(model.Unknown, makeFeedRow(item, at, githubOrigin))
			continue
		}
		if item.Changed.State != "pending" && item.Changed.State != "needs_reapproval" {
			incoming = append(incoming, item)
			continue
		}
		v, _, err := s.journal.Get(item.ID, at)
		if errors.Is(err, approval.ErrNotFound) || err == nil && !v.Approvable() {
			continue // the action moved since the feed snapshot
		}
		if err != nil {
			model.Rows = append(model.Rows, pendingSummaryOnly(item, at, githubOrigin))
			continue
		}
		if item.WindowEligible && item.Changed.State == "pending" {
			windowCandidates++
		}
		row := actionRow(v, item, at)
		if v.Type == approval.Merge {
			context := itemContent(item, githubOrigin)
			row.MergeContext = &context
		}
		row.RequiresPasskey = v.Type == approval.Rules && sess.Kind != viaPasskey
		if !row.RequiresPasskey {
			detail, err := s.proposalDetail(v, sess, at, false)
			if err == nil {
				detail.FromList = true
				row.Detail = &detail
				if label := detail.WindowControls.Rechecking; label != "" {
					row.State = label
				}
				row.Select = !detail.WindowControls.Covered && item.BatchEligible && s.supports(item.Type)
				model.Batch = model.Batch || row.Select
			}
		}
		model.Rows = append(model.Rows, row)
	}
	slices.SortStableFunc(model.Rows, comparePending)
	slices.SortFunc(model.ActiveRuns, func(a, b feedRow) int { return newestChange(a.At, b.At, a.seq, b.seq) })
	snapshot.Items = incoming
	model.ApproveAll = s.windowBar(at, sess.csrf, windowCandidates)
	if s.canOpenWindow() {
		if j, ok := s.journal.(interface {
			WindowFeed(int64) []approval.WindowEvent
		}); ok {
			for _, e := range j.WindowFeed(snapshot.LastSeq) {
				snapshot.Items = append(snapshot.Items, approval.IncomingItem{Seq: e.Seq, Changed: approval.IncomingStep{At: e.At}, WindowEvent: &e})
			}
		}
		if raw := r.URL.Query().Get("window"); raw != "" {
			seq, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || seq <= 0 {
				http.NotFound(w, r)
				return
			}
			snapshot.Items = slices.DeleteFunc(snapshot.Items, func(item approval.IncomingItem) bool { return item.WindowSequence != seq })
			model.ApproveAll.Filter = seq
		}
	}
	model.Feed, model.NextBefore = incomingPage(snapshot, at, before, githubOrigin)
	render(w, "home", http.StatusOK, model)
}
