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
	}
	if err := json.Unmarshal(b, &vectors); err != nil || len(vectors) == 0 {
		t.Fatal("missing vectors", err)
	}
	rows := fixture(t, "answer-hashes")
	for i, v := range vectors {
		q := OpenQuestion{ID: v.Question, Answerable: true}
		var selections []QuestionSelection
		for _, a := range v.Answers {
			p := questionPrompt{Header: a.Header, Multiple: true}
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
	fake := egresstest.NewSignalServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
