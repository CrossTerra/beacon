package approval

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

func TestQuestionReadsRefuseRedirectsAndWrongPerson(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	var forwarded atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { forwarded.Add(1) }))
	defer other.Close()
	for _, tc := range []struct {
		name  string
		serve http.HandlerFunc
	}{
		{"redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) }},
		{"wrong fallback person", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == openQuestionsPath {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			fmt.Fprintln(w, `{"person":{"id":"act_01m6a6ft00e40r2081040g2082"},"questions":[]}`)
		}},
		{"opaque failure", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "fixture private question", http.StatusServiceUnavailable)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", "sig_fixture_app"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path := r.URL.RequestURI()
				if r.Method != http.MethodGet || path != "/api/questions" &&
					!(tc.name == "wrong fallback person" && path == "/api/queue?limit=1&text=false") {
					t.Error("question list did not use the inbox or its envelope-only fallback after 404")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				tc.serve(w, r)
			}))
			defer fake.Close()
			got, err := ReadOpenQuestions(t.Context(), fake.URL, person, func(h http.Header) {
				h.Set("Authorization", "Bearer sig_fixture_app")
			})
			if got != nil || err != errOpenQuestions || forwarded.Load() != 0 {
				t.Fatal("question read forwarded a request or released an invalid result")
			}
		})
	}
}

func TestQuestionAnswerUsesExactPromptKeys(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	const id = "evt_01m0000000e008000000000001"
	const exact = `"header":"Format","question":"Which format?","options":[{"label":"Plain","description":"Plain text"},{"label":"Table"}],"multiple":false`
	for _, tc := range []struct {
		name, metadata string
		answerable     bool
		displayOptions int
	}{
		{"array alias", `{"questions":[{` + exact + `}],"Questions":[{"header":"Other","question":"Other?"}]}`, true, 2},
		{"prompt aliases", `{"questions":[{` + exact + `,"Header":"Other","Question":"Other?","Options":[{"label":"Other"}],"Multiple":true}]}`, true, 2},
		{"option aliases", `{"questions":[{"header":"Format","question":"Which format?","options":[{"label":"Plain","description":"Plain text","Label":"Other","Description":"Other text"},{"label":"Table"}],"multiple":false}]}`, true, 2},
		{"array alias only", `{"Questions":[{` + exact + `}]}`, false, 2},
		{"header alias only", `{"questions":[{"Header":"Format","question":"Which format?"}]}`, false, 0},
		{"question alias only", `{"questions":[{"header":"Format","Question":"Which format?"}]}`, false, 0},
		{"label alias only", `{"questions":[{"header":"Format","question":"Which format?","options":[{"Label":"Plain"}]}]}`, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"questions":[{"id":%q,"type":"question.asked","to":[%q],"created_at":"2026-12-02T11:00:00Z","metadata":%s}]}`, id, person, tc.metadata)
			}))
			defer fake.Close()
			qs, err := ReadOpenQuestions(t.Context(), fake.URL, person, egresstest.ApprovalApp)
			must(t, err)
			if len(qs) != 1 || qs[0].Answerable != tc.answerable {
				t.Fatalf("wrong answerability: %+v", qs)
			}
			q := qs[0]
			if len(q.Prompts) != 1 {
				t.Fatalf("wrong displayed prompt count: %+v", q.Prompts)
			}
			p := q.Prompts[0]
			if p.Header != "Format" || p.Question != "Which format?" || len(p.Options) != tc.displayOptions ||
				(len(p.Options) > 0 && p.Options[0].Label != "Plain") {
				t.Fatalf("wrong displayed prompt: %+v", p)
			}
			if !tc.answerable {
				if _, _, err := FreezeQuestionAnswer(q, []QuestionSelection{{Custom: "Fixture"}}); err == nil {
					t.Fatal("froze a prompt missing an exact required key")
				}
				return
			}
			if p.Multiple || p.Options[0].Description != "Plain text" {
				t.Fatalf("alternate-case key changed the displayed prompt: %+v", p)
			}
			answer, preview, err := FreezeQuestionAnswer(q, []QuestionSelection{{Selected: []string{"Plain"}}})
			must(t, err)
			want, err := digest(Object{"question": id, "answers": []any{Object{"header": "Format", "selected": []any{"Plain"}}}})
			must(t, err)
			if answer.Hash() != want || preview[0].Header != "Format" {
				t.Fatal("frozen answer did not bind the exact displayed prompt")
			}
			for _, labels := range [][]string{{"Other"}, {"Plain", "Table"}} {
				if _, _, err := FreezeQuestionAnswer(q, []QuestionSelection{{Selected: labels}}); err == nil {
					t.Fatalf("accepted selection %q from an alternate-case key", labels)
				}
			}
		})
	}
}

func TestStrictQuestionPromptsRejectsNonStringRequiredFields(t *testing.T) {
	for _, prompt := range []string{
		`{"header":true,"question":"Which format?"}`,
		`{"header":"Format","question":1}`,
		`{"header":"Format","question":"Which format?","options":[{"label":null}]}`,
	} {
		if _, ok := strictQuestionPrompts([]byte(`{"questions":[` + prompt + `]}`)); ok {
			t.Errorf("strict prompt decoder accepted non-string field: %s", prompt)
		}
	}
}

func TestQuestionPreviewKeepsUsablePromptsAndOptions(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	const id = "evt_01m0000000e008000000000001"
	for _, tc := range []struct {
		name, prompt string
		wantOptions  []questionOption
	}{
		{"mistyped header", `{"Header":"Format","header":true,"question":"Which format?"}`, nil},
		{"mistyped question", `{"header":"Format","question":1,"Question":"Which format?"}`, nil},
		{"mistyped labels", `{"header":"Format","question":"Which format?","options":[{"Label":"Plain","label":true,"description":"Plain text"},{"label":[]},{"label":"Table"}]}`,
			[]questionOption{{Label: "Plain", Description: "Plain text"}, {Label: "Table"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"questions":[{"id":%q,"type":"question.asked","to":[%q],"created_at":"2026-12-02T11:00:00Z","metadata":{"questions":[
					{"header":"First","question":"Still visible?"},
					{"header":false,"question":"No usable header"},
					%s,
					{"header":"Last","question":"Also visible?"}
				]}}]}`, id, person, tc.prompt)
			}))
			defer fake.Close()
			qs, err := ReadOpenQuestions(t.Context(), fake.URL, person, egresstest.ApprovalApp)
			must(t, err)
			if len(qs) != 1 || qs[0].Answerable || len(qs[0].Prompts) != 3 {
				t.Fatalf("expected three display-only prompts, got %+v", qs)
			}
			p := qs[0].Prompts
			if p[0].Header != "First" || p[1].Header != "Format" || p[1].Question != "Which format?" || p[2].Header != "Last" || !slices.Equal(p[1].Options, tc.wantOptions) {
				t.Fatalf("wrong displayed prompts: %+v", p)
			}
			if _, _, err := FreezeQuestionAnswer(qs[0], []QuestionSelection{{Custom: "First"}, {Custom: "Format"}, {Custom: "Last"}}); err == nil {
				t.Fatal("froze an answer to a recovered preview")
			}
		})
	}
}

func TestQuestionPreviewKeepsOriginalArrayLimits(t *testing.T) {
	for _, raw := range []string{
		`{"questions":[{"Header":"Format","question":"Which format?"},null,null,null,null]}`,
		`{"questions":[{"Header":"Format","question":"Which format?","options":[{"Label":"Plain"},null,null,null,null,null,null]}]}`,
	} {
		if got := questionPromptPreview([]byte(raw)); len(got) != 0 {
			t.Fatalf("discarding malformed entries bypassed a display limit: %+v", got)
		}
	}
}

func TestStrictQuestionPromptsTreatsOptionalNullAsAbsent(t *testing.T) {
	prompts, ok := strictQuestionPrompts([]byte(`{"questions":[
		{"header":"Format","question":"Which format?","multiple":null,"options":null},
		{"header":"Output","question":"Which output?","options":[{"label":"Plain","description":null}]}
	]}`))
	if !ok || len(prompts) != 2 || prompts[0].Multiple || prompts[0].Options != nil ||
		len(prompts[1].Options) != 1 || prompts[1].Options[0] != (questionOption{Label: "Plain"}) {
		t.Fatalf("optional null did not use default values: %+v", prompts)
	}
}
