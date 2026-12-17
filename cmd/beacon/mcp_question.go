package main

import (
	"context"
	"encoding/json"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

// askedQuestionID reads the question event ID from Signal's ask_question result: its structured content, or
// the JSON text of its first content item. Anything else gives "".
func askedQuestionID(result any) string {
	r, _ := result.(map[string]any)
	if r == nil || r["isError"] == true {
		return ""
	}
	pick := func(v any) string {
		o, _ := v.(map[string]any)
		id, _ := o["question"].(string)
		if approval.ValidID(id, "evt") {
			return id
		}
		return ""
	}
	if id := pick(r["structuredContent"]); id != "" {
		return id
	}
	content, _ := r["content"].([]any)
	for _, c := range content {
		item, _ := c.(map[string]any)
		text, _ := item["text"].(string)
		var v any
		if item["type"] == "text" && json.Unmarshal([]byte(text), &v) == nil {
			if id := pick(v); id != "" {
				return id
			}
		}
	}
	return ""
}

// reportQuestion tells Beacon's service that this assistant asked the person a question, so Beacon shows it
// without waiting for its next read and, for the work loop, wakes the loop when it is answered (DEC-126).
// It is best effort: a failure only means Beacon finds the question on its next read.
func (f *mcpForwarder) reportQuestion(id string) {
	dir, err := localstate.Dir(f.state, false)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = actsocket.Call(ctx, dir, approval.Object{"op": "question-asked", "id": id}, 0)
}
