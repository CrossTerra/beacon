package main

import "testing"

func TestAskedQuestionIDReadsSignalsResult(t *testing.T) {
	const id = "evt_01ma0wx349f00tps57vdj7v1bb"
	for _, tc := range []struct {
		result any
		want   string
	}{
		{map[string]any{"structuredContent": map[string]any{"question": id}}, id},
		{map[string]any{"content": []any{map[string]any{"type": "text", "text": `{"question":"` + id + `","url":"/e/` + id + `"}`}}}, id},
		{map[string]any{"isError": true, "structuredContent": map[string]any{"question": id}}, ""},
		{map[string]any{"structuredContent": map[string]any{"question": "apr_01ma0wx349f00tps57vdj7v1bb"}}, ""},
		{map[string]any{"content": []any{map[string]any{"type": "text", "text": "not json"}}}, ""},
		{nil, ""},
	} {
		if got := askedQuestionID(tc.result); got != tc.want {
			t.Fatalf("%v: got %q", tc.result, got)
		}
	}
}
