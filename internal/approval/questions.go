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

// Queue pagination applies to triage, not questions. Request the minimum
// triage page until Signal deploys the dedicated questions list.
const openQuestionsPath = "/api/queue?limit=1&text=false"
const questionThreadPath = "/api/threads/"
const questionThreadQuery = "?text=false"
const maxOpenQuestions = 100 // Signal's visibility-filtered list limit

var errOpenQuestions = errors.New("cannot read open Signal questions")

// OpenQuestion is the display-only projection of an open question event.
type OpenQuestion struct {
	ID, URL, Asker, ThreadTitle string
	OpenedAt                    time.Time
	Sealed                      bool
	Prompts                     []questionPrompt
}

type questionPrompt struct {
	Header   string
	Question string
	Options  []struct{ Label, Description string }
}

type questionEvent struct {
	ID, Type  string
	ThreadID  string    `json:"thread_id"`
	CreatedAt time.Time `json:"created_at"`
	To        []string
	Actor     struct{ Name, Handle string }
	Sealed    json.RawMessage
	Metadata  json.RawMessage
}

// QuestionEgress is shared by the question reader and beacon egress.
func QuestionEgress(origin string) (egress.Host, error) {
	host, err := RecordEgress(origin)
	if err != nil {
		return egress.Host{}, err
	}
	host.Purpose = "Beacon Go service: open agent questions (GET " + openQuestionsPath + "); question thread titles (GET " + questionThreadPath + "{id}" + questionThreadQuery + ")"
	return host, nil
}

// ReadOpenQuestions uses the bound approval-app authorization hook for this
// poll only. Both reads ask Signal not to open sealed content (DEC-471).
// It returns only the card projection, not raw reply or error text.
func ReadOpenQuestions(ctx context.Context, origin, person string, authorize func(http.Header)) ([]OpenQuestion, error) {
	host, err := QuestionEgress(origin)
	if err != nil || authorize == nil || !ValidID(person, "act") {
		return nil, errOpenQuestions
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client := &http.Client{
		Transport:     egress.SingleRequestTransport([]string{host.Address}),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	get := func(path string, limit int64, dst any) bool {
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
		if err != nil || ctx.Err() != nil {
			return false
		}
		r.Header.Set("User-Agent", "beacon-app")
		authorize(r.Header)
		res, err := client.Do(r)
		if err != nil {
			return false
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return false
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
		return err == nil && int64(len(b)) <= limit && json.Unmarshal(b, dst) == nil
	}
	var list struct {
		Person    struct{ ID string }
		Questions []questionEvent
	}
	if !get(openQuestionsPath, 16<<20, &list) || list.Person.ID != person || list.Questions == nil || len(list.Questions) > maxOpenQuestions {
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
		q := OpenQuestion{ID: event.ID, URL: origin + "/e/" + event.ID, OpenedAt: event.CreatedAt,
			Sealed: len(event.Sealed) != 0 && !bytes.Equal(event.Sealed, []byte("null"))}
		if !q.Sealed {
			var meta struct{ Questions []questionPrompt }
			if json.Unmarshal(event.Metadata, &meta) == nil && len(meta.Questions) <= 4 {
				for _, p := range meta.Questions {
					if p.Header == "" || p.Question == "" || len(p.Options) > 6 {
						continue
					}
					p.Header, p.Question = limitQuestionText(p.Header, 30), limitQuestionText(p.Question, 4000)
					for i := range p.Options {
						o := &p.Options[i]
						o.Label, o.Description = limitQuestionText(o.Label, 60), limitQuestionText(o.Description, 200)
					}
					q.Prompts = append(q.Prompts, p)
				}
			}
			q.Asker = limitQuestionText(event.Actor.Name, 200)
			if q.Asker == "" {
				q.Asker = limitQuestionText(event.Actor.Handle, 200)
			}
			// Queue events have a current thread ID, not its title. Read only
			// validated IDs, once per thread per poll, within the same deadline.
			if ValidID(event.ThreadID, "thr") {
				title, found := titles[event.ThreadID]
				if !found {
					var thread struct{ ID, Title string }
					if get(questionThreadPath+event.ThreadID+questionThreadQuery, 1<<20, &thread) && thread.ID == event.ThreadID {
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
