package approval

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/contracttest"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

func TestSignalQuestionAnswerHashVectors(t *testing.T) {
	b, err := os.ReadFile("../../contracts/answer-hashes.json")
	if err != nil {
		t.Fatal(err)
	}
	const path = contractDir + "answer-hashes.json"
	var vectors []struct {
		Question  string                  `json:"question"`
		Answers   []QuestionAnswerPreview `json:"answers"`
		Canonical string                  `json:"canonical"`
		Hash      string                  `json:"answer_hash"`
		Raw       string                  `json:"raw_json"`
		Reject    bool                    `json:"reject"`
	}
	if err := json.Unmarshal(b, &vectors); err != nil || len(vectors) == 0 {
		t.Fatal("missing vectors", err)
	}
	rows := fixture(t, "answer-hashes")
	for i, v := range vectors {
		if v.Reject {
			if _, err := ParseObject([]byte(v.Raw)); err == nil {
				t.Fatal("accepted malformed answer statement")
			}
			continue
		}
		q := OpenQuestion{ID: v.Question, Answerable: true}
		var selections []QuestionSelection
		for _, a := range v.Answers {
			p := questionPrompt{Header: a.Header, Multiple: true}
			if !p.validForAnswer() {
				t.Fatal("fixture header is not answerable")
			}
			for _, label := range a.Selected {
				p.Options = append(p.Options, questionOption{Label: label})
			}
			q.Prompts = append(q.Prompts, p)
			custom := "\ufeff " + a.Custom + "\u2029" // JS trim, or omit if blank
			selections = append(selections, QuestionSelection{Selected: a.Selected, Custom: custom})
		}
		answer, preview, err := FreezeQuestionAnswer(q, selections)
		if err != nil || !*contracttest.Update && answer.Hash() != v.Hash {
			t.Fatalf("hash = %q, want %q; err = %v", answer.Hash(), v.Hash, err)
		}
		got, err := Canonical(questionAnswerStatement(q.ID, preview))
		if err != nil || !*contracttest.Update && string(got) != v.Canonical {
			t.Fatalf("canonical bytes = %q, want %q; err = %v", got, v.Canonical, err)
		}
		if *contracttest.Update {
			obj(rows[i])["canonical"], obj(rows[i])["answer_hash"] = string(got), answer.Hash()
		}
		var onWire []Object
		if err := json.Unmarshal(answer.wire, &onWire); err != nil {
			t.Fatal(err)
		}
		for i, a := range onWire {
			if labels, ok := a["selected"].([]any); !ok || len(labels) != len(v.Answers[i].Selected) || a["header"] != nil ||
				v.Answers[i].Custom == "" && a["custom"] != nil || v.Answers[i].Custom != "" && a["custom"] != v.Answers[i].Custom {
				t.Fatal("wire answers differ from contract")
			}
		}
	}
	if *contracttest.Update {
		contracttest.Write(t, path, rows)
	}
}

func TestQuestionWithLoneSurrogateIsDisplayOnly(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	server := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"questions":[{"id":"evt_01m0000000e008000000000001","type":"question.asked","to":["`+person+`"],"created_at":"2026-12-02T11:00:00Z","metadata":{"questions":[{"header":"Before \ud800 after","question":"Pick one"}]}}]}`)
	}))
	defer server.Close()
	qs, err := ReadOpenQuestions(t.Context(), server.URL, person, egresstest.ApprovalApp)
	must(t, err)
	if len(qs) != 1 || qs[0].Answerable || len(qs[0].Prompts) != 1 {
		t.Fatal("repaired prompt must be display-only")
	}
	if _, _, err := FreezeQuestionAnswer(qs[0], []QuestionSelection{{Custom: "fixture"}}); err == nil {
		t.Fatal("froze an answer to a repaired prompt")
	}
}

func TestQuestionAnswerUTF16Limit(t *testing.T) {
	q := OpenQuestion{ID: "evt_01m0000000e008000000000001", Answerable: true, Prompts: []questionPrompt{{Header: "Format"}}}
	s := strings.Repeat("😀", 2000)
	if _, _, err := FreezeQuestionAnswer(q, []QuestionSelection{{Custom: s}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := FreezeQuestionAnswer(q, []QuestionSelection{{Custom: s + "a"}}); err == nil {
		t.Fatal("accepted more than 4,000 UTF-16 code units")
	}
}

func TestQuestionAnswerDoesNotFollowRedirectOrRetryOffline(t *testing.T) {
	q := OpenQuestion{ID: "evt_01m0000000e008000000000001", Answerable: true, Prompts: []questionPrompt{{Header: "Format"}}}
	answer, _, err := FreezeQuestionAnswer(q, []QuestionSelection{{Custom: "fixture"}})
	if err != nil {
		t.Fatal(err)
	}
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("forwarded a question answer") }))
	defer other.Close()
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", "sig_fixture_app"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.RequestURI() != fmt.Sprintf("/api/questions/%s", q.ID) {
			t.Error("wrong endpoint")
		}
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	send := func() QuestionSendResult {
		return PostQuestionAnswer(t.Context(), fake.URL, func(h http.Header) { h.Set("Authorization", "Bearer sig_fixture_app") }, answer, []byte{42}, time.Now())
	}
	if got := send(); got != QuestionRefused {
		t.Errorf("redirect: got %v", got)
	}
	fake.Close()
	if got := send(); got != QuestionNotSent {
		t.Errorf("offline: got %v", got)
	}
}
