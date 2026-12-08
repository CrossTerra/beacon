package review

import (
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func (s *Site) SetMergeLabels(labels *approval.MergeLabels) { s.mergeLabels = labels }

// SetQuestions sets a memory-only snapshot reader before serving. Only the
// signed-in home page and answer preparation read it; neither polls Signal.
func (s *Site) SetQuestions(snapshot func() ([]approval.OpenQuestion, bool)) { s.questions = snapshot }
func (s *Site) SetQuestionCapability(g approval.CapabilityGate)              { s.questionCapability = g }

type questionCard struct {
	approval.OpenQuestion
	CSRF    string
	CanEdit bool
}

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
		Rows                                    []feedRow
		Questions                               []questionCard
		QuestionsConfigured                     bool
		QuestionsAvailable                      bool
		QuestionsMissing, QuestionAnswerMissing string
		PlaybookConfigured                      bool
		PlaybookAvailable                       bool
		PlaybookDispositions                    bool
		PlaybookInbox                           approval.PlaybookInbox
		PlaybookMissing                         string
		Personal                                personalCards
		Unknown                                 []feedRow
		ActiveRuns                              []feedRow
		HasRunHistory                           bool
		CSRF                                    string
		Live, Settings, Batch                   bool
		Feed                                    []feedRow
		OlderPage                               bool
		NextBefore                              string
		ApproveAll                              *windowBar
	}{CSRF: sess.csrf, Live: s.actions.Approve != nil, Settings: s.hasSettings(), OlderPage: before.seq != 0, Personal: s.personalCards(sess)}
	if s.questions != nil {
		model.QuestionsConfigured = true
		questions, available := s.questions()
		model.QuestionsAvailable = available
		if s.questionCapability != nil {
			caps := s.questionCapability()
			model.QuestionsMissing, model.QuestionAnswerMissing = caps.MissingFor("questions"), caps.MissingFor("question_answer")
		}
		for _, q := range questions {
			model.Questions = append(model.Questions, questionCard{q, sess.csrf, s.sendAnswer != nil && sess.Kind == viaPasskey && q.Answerable})
		}
	}
	if s.playbook != nil {
		model.PlaybookConfigured = true
		model.PlaybookInbox, model.PlaybookAvailable = s.playbook.Inbox()
		model.PlaybookDispositions = s.playbook.dispositions(model.PlaybookInbox)
		model.PlaybookMissing = s.playbook.missing("playbook_inbox")
	}
	var githubOrigin string
	for _, target := range s.actions.Targets {
		if target.Service == "github" {
			githubOrigin = target.Origin
			break
		}
	}
	// Partition the same snapshot before pagination. Pending requests stay in
	// proposal order for /freeze; standing rows never consume an Incoming slot.
	incoming := snapshot.Items[:0]
	labels := s.mergeLabels.Snapshot()
	windowCandidates := 0
	for _, item := range snapshot.Items {
		labels.Apply(&item, at)
		if item.Run != nil {
			model.HasRunHistory = true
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
		controls := s.windowControls(item.ID, at, sess)
		if item.WindowEligible && item.Changed.State == "pending" {
			windowCandidates++
		}
		selectable := !controls.Covered && item.BatchEligible && s.supports(item.Type)
		model.Batch = model.Batch || selectable
		row := makeFeedRow(item, at, githubOrigin)
		row.Select = selectable
		row.WindowControls, row.CSRF = controls, sess.csrf
		model.Rows = append(model.Rows, row)
	}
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
