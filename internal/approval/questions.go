package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/CrossTerra/beacon/internal/egress"
)

const openQuestionsPath = "/api/questions"                    // Signal's inbox always returns sealed envelopes; it does not take a text flag
const fallbackQuestionsPath = "/api/queue?limit=1&text=false" // limit applies to triage, not questions
const questionThreadPath = "/api/threads/"
const questionThreadQuery = "?text=false"
const maxOpenQuestions = 100 // Signal's visibility-filtered list limit

var questionRoutes = [...]string{
	"GET " + openQuestionsPath,
	"GET " + fallbackQuestionsPath,
	"GET " + questionThreadPath + "{id}" + questionThreadQuery,
	"POST " + openQuestionsPath + "/{id}",
}

var errOpenQuestions = errors.New("cannot read open Signal questions")

// OpenQuestion projects the inbox fields needed for display and answer validation.
type OpenQuestion struct {
	ID, URL, Asker, ThreadTitle string
	OpenedAt                    time.Time
	Sealed                      bool
	Answerable                  bool // dedicated inbox and complete, unsealed prompts
	Restricted                  bool
	Prompts                     []questionPrompt
}

type questionPrompt struct {
	Header   string
	Question string
	Options  []questionOption
	Multiple bool
}

type questionOption struct{ Label, Description string }

// Use the strict parse itself for answerable prompts. Decoding it into structs
// with encoding/json would match alternate-case names as aliases.
// For optional multiple, options and description fields, null still means
// absent (false, nil and empty respectively), as with encoding/json.
func strictQuestionPrompts(raw json.RawMessage) ([]questionPrompt, bool) {
	meta, err := ParseObject(raw)
	if err != nil {
		return nil, false
	}
	items, ok := meta["questions"].([]any)
	if !ok || len(items) > 4 {
		return nil, false
	}
	prompts := make([]questionPrompt, 0, len(items))
	for _, item := range items {
		fields, ok := item.(Object)
		if !ok {
			return nil, false
		}
		header, headerOK := fields["header"].(string)
		question, questionOK := fields["question"].(string)
		if !headerOK || !questionOK {
			return nil, false
		}
		multiple, boolOK := fields["multiple"].(bool)
		options, arrayOK := fields["options"].([]any)
		if !boolOK && fields["multiple"] != nil || !arrayOK && fields["options"] != nil {
			return nil, false
		}
		p := questionPrompt{Header: header, Question: question, Multiple: multiple}
		for _, option := range options {
			fields, ok := option.(Object)
			if !ok {
				return nil, false
			}
			label, labelOK := fields["label"].(string)
			description, stringOK := fields["description"].(string)
			if !labelOK || !stringOK && fields["description"] != nil {
				return nil, false
			}
			p.Options = append(p.Options, questionOption{Label: label, Description: description})
		}
		prompts = append(prompts, p)
	}
	return prompts, true
}

// questionPreviewField tolerates mismatched types only in the display decoder.
// It keeps the last non-null value of the right type, allowing alternate-case keys.
type questionPreviewField[T any] struct{ value T }

func (f *questionPreviewField[T]) UnmarshalJSON(raw []byte) error {
	var value *T
	if json.Unmarshal(raw, &value) == nil && value != nil {
		f.value = *value
	}
	return nil
}

// Decode prompts and options separately so one unusable entry doesn't hide
// its siblings. The original array lengths still count against display limits.
func questionPromptPreview(raw json.RawMessage) []questionPrompt {
	var meta struct {
		Questions questionPreviewField[[]json.RawMessage]
	}
	if json.Unmarshal(raw, &meta) != nil || len(meta.Questions.value) > 4 {
		return nil
	}
	var prompts []questionPrompt
	for _, item := range meta.Questions.value {
		var fields struct {
			Header, Question questionPreviewField[string]
			Options          questionPreviewField[[]json.RawMessage]
			Multiple         questionPreviewField[bool]
		}
		if json.Unmarshal(item, &fields) != nil || fields.Header.value == "" || fields.Question.value == "" || len(fields.Options.value) > 6 {
			continue
		}
		p := questionPrompt{Header: fields.Header.value, Question: fields.Question.value, Multiple: fields.Multiple.value}
		for _, item := range fields.Options.value {
			var fields struct{ Label, Description questionPreviewField[string] }
			if json.Unmarshal(item, &fields) == nil && fields.Label.value != "" {
				p.Options = append(p.Options, questionOption{Label: fields.Label.value, Description: fields.Description.value})
			}
		}
		prompts = append(prompts, p)
	}
	return prompts
}

type questionEvent struct {
	ID, Type    string
	ThreadID    string    `json:"thread_id"`
	ThreadTitle string    `json:"thread_title"`
	Restricted  bool      `json:"thread_restricted"`
	CreatedAt   time.Time `json:"created_at"`
	To          []string
	Actor       struct{ Name, Handle string }
	Sealed      json.RawMessage
	Metadata    json.RawMessage
}

// QuestionEgress is shared by the question client and beacon egress.
func QuestionEgress(origin string) (egress.Host, error) {
	host, err := RecordEgress(origin)
	if err != nil {
		return egress.Host{}, err
	}
	host = host.WithRoutes("Beacon Go service: open agent questions, legacy fallback reads, and passkey-verified answers", questionRoutes[:])
	return host, nil
}

func signalSingleRequestClient(host egress.Host) *http.Client {
	return &http.Client{
		Transport:     egress.SingleRequestTransport([]string{host.Address}),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ReadOpenQuestions uses the bound approval-app authorization hook for this
// poll only. The inbox is envelope-only for sealed questions, and fallback
// reads request text=false (Signal DEC-471). No raw replies or errors escape.
func ReadOpenQuestions(ctx context.Context, origin, person string, authorize func(http.Header)) ([]OpenQuestion, error) {
	policy := capabilityPolicy(ctx)
	if err := policy.Gate.Require("questions"); err != nil {
		return nil, err
	}
	host, err := QuestionEgress(origin)
	if err != nil || authorize == nil || !ValidID(person, "act") {
		return nil, errOpenQuestions
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client := signalSingleRequestClient(host)
	defer client.CloseIdleConnections()
	get := func(path string, limit int64, dst any) int {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
		if err != nil || ctx.Err() != nil {
			return 0
		}
		r.Header.Set("User-Agent", signalAppUserAgent())
		authorize(r.Header)
		res, err := client.Do(r)
		if err != nil {
			return 0
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return res.StatusCode
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
		if err != nil || int64(len(b)) > limit || json.Unmarshal(b, dst) != nil {
			return 0
		}
		return http.StatusOK
	}
	var list struct {
		Person    struct{ ID string }
		Questions []questionEvent
	}
	status := get(openQuestionsPath, 16<<20, &list)
	fallback := status == http.StatusNotFound
	if fallback {
		if policy.Gate != nil && !policy.Gate().Unknown() {
			policy.Observe404("questions")
			return nil, errOpenQuestions
		}
		status = get(fallbackQuestionsPath, 16<<20, &list)
	}
	if status != http.StatusOK || fallback && list.Person.ID != person || list.Questions == nil || len(list.Questions) > maxOpenQuestions {
		return nil, errOpenQuestions
	}
	// Signal opens the ask at the event's created_at, not its occurred_at.
	slices.SortStableFunc(list.Questions, func(a, b questionEvent) int { return a.CreatedAt.Compare(b.CreatedAt) })
	questions := make([]OpenQuestion, 0, len(list.Questions))
	seen, titles := make(map[string]bool), make(map[string]string)
	for _, event := range list.Questions {
		if event.Type != "question.asked" || !ValidID(event.ID, "evt") || event.CreatedAt.IsZero() ||
			!slices.Contains(event.To, person) || seen[event.ID] {
			continue
		}
		seen[event.ID] = true
		q := OpenQuestion{ID: event.ID, URL: origin + "/e/" + event.ID, OpenedAt: event.CreatedAt, Restricted: event.Restricted,
			Sealed: len(event.Sealed) != 0 && !bytes.Equal(event.Sealed, []byte("null"))}
		if !q.Sealed {
			prompts, strict := strictQuestionPrompts(event.Metadata)
			if !strict {
				// A loose projection may be useful for display, but cannot be frozen.
				prompts = questionPromptPreview(event.Metadata)
			}
			q.Answerable = !fallback && strict && len(prompts) > 0 && policy.Gate.Require("question_answer") == nil
			for _, p := range prompts {
				if p.Header == "" || p.Question == "" || len(p.Options) > 6 {
					q.Answerable = false
					continue
				}
				q.Answerable = q.Answerable && p.validForAnswer()
				p.Header, p.Question = limitQuestionText(p.Header, 30), limitQuestionText(p.Question, 4000)
				for i := range p.Options {
					o := &p.Options[i]
					o.Label, o.Description = limitQuestionText(o.Label, 60), limitQuestionText(o.Description, 200)
				}
				q.Prompts = append(q.Prompts, p)
			}
			q.Asker = limitQuestionText(event.Actor.Name, 200)
			if q.Asker == "" {
				q.Asker = limitQuestionText(event.Actor.Handle, 200)
			}
			if !fallback {
				q.ThreadTitle = limitQuestionText(event.ThreadTitle, 300)
			} else if ValidID(event.ThreadID, "thr") {
				// Queue events lack titles. Read only validated IDs, once per thread.
				title, found := titles[event.ThreadID]
				if !found {
					var thread struct{ ID, Title string }
					if get(questionThreadPath+event.ThreadID+questionThreadQuery, 1<<20, &thread) == http.StatusOK && thread.ID == event.ThreadID {
						title = limitQuestionText(thread.Title, 300)
					}
					titles[event.ThreadID] = title
				}
				q.ThreadTitle = title
			}
		}
		questions = append(questions, q)
	}
	return questions, nil
}

func limitQuestionText(s string, maxRunes int) string {
	for i := range s {
		if maxRunes == 0 {
			return s[:i] + "…"
		}
		maxRunes--
	}
	return s
}
