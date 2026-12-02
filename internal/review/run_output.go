package review

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
)

const (
	outputTailBytes = 256 << 10
	outputMessages  = 5
	outputTextLimit = 8_000
)

type latestOutput struct {
	State, Step                 string
	Active, LocalOnly, Readable bool
	Messages                    []outputMessage
}

type outputMessage struct {
	At   time.Time
	Text string
}

func (s *Site) latestRunOutput(v approval.View, read bool) *latestOutput {
	if v.Type != approval.Run || v.Status != "executed" || !approval.ValidID(v.RunnerID, "run") {
		return nil // only confirmed launches have output, even if a path already exists
	}
	state := string(v.RunnerState)
	switch v.RunOutcome.Kind {
	case approval.RunnerFinished, approval.RunnerFailed:
		state = string(v.RunOutcome.Kind) // cleanup does not erase the outcome
	}
	if state == "" {
		state = string(approval.RunnerWorking)
	}
	out := &latestOutput{State: timelineStateLabel(approval.Run, state)}
	if s.origin.URL() != approval.LocalOrigin {
		out.LocalOnly = true
		return out // even an authenticated tailnet browser may be off this Mac
	}
	out.Active = (approval.RunSummary{State: state}).Running()
	if read {
		out.Messages, out.Step, out.Readable = readLatestOutput(s.state, v.RunnerID)
		if !out.Active {
			out.Step = "" // do not present stale progress as current after the run ends
		}
	}
	return out
}

func readLatestOutput(dir, runner string) ([]outputMessage, string, bool) {
	f, err := approval.OpenRunOutput(dir, runner)
	if err != nil {
		return nil, "", false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() < 0 || st.Size() > approval.MaxRunOutputBytes {
		return nil, "", false
	}
	start := max(0, st.Size()-outputTailBytes)
	data := make([]byte, st.Size()-start)
	if _, err := f.ReadAt(data, start); err != nil {
		return nil, "", false
	}
	if current, err := f.Stat(); err != nil || current.Size() < st.Size() || current.Size() > approval.MaxRunOutputBytes {
		return nil, "", false
	}
	if start > 0 {
		// The tail can start inside an event. Never interpret the suffix of that line.
		_, data, _ = bytes.Cut(data, []byte{'\n'})
	}
	messages, step := parseLatestOutput(data)
	return messages, step, true
}

func parseLatestOutput(data []byte) ([]outputMessage, string) {
	type part struct{ id, text string }
	type message struct {
		parts []part
		index map[string]int
		at    time.Time
		pos   int
	}
	byID := make(map[string]*message)
	var step string
	for pos := 0; len(data) > 0; pos++ {
		line, rest, complete := bytes.Cut(data, []byte{'\n'})
		if !complete {
			break // a live writer can leave a partial record at the end of the snapshot
		}
		data = rest
		var event struct {
			Type, Role string
			Timestamp  int64 // OpenCode emits Unix milliseconds
			Part       struct {
				ID, MessageID, Type, Role, Text, Tool string
				State                                 struct{ Status string }
			}
		}
		if json.Unmarshal(line, &event) != nil {
			continue
		}
		p := event.Part
		switch event.Type {
		case "step_start":
			step = "Running a step"
		case "step_finish", "error":
			step = ""
		case "tool_use":
			step = outputToolStep(p.Tool, p.State.Status)
		case "text":
			// In the CLI stream, `text` is the assistant event; reject mismatched
			// part types and explicit non-assistant roles if those fields are present.
			if p.ID == "" || p.MessageID == "" || p.Type != "" && p.Type != "text" ||
				event.Role != "" && event.Role != "assistant" || p.Role != "" && p.Role != "assistant" {
				continue
			}
			step = ""
			m := byID[p.MessageID]
			if m == nil {
				m = &message{index: make(map[string]int)}
				byID[p.MessageID] = m
			}
			m.pos = pos
			if event.Timestamp > 0 && event.Timestamp < 253402300800000 { // before year 10000
				m.at = time.UnixMilli(event.Timestamp).UTC()
			}
			if i, ok := m.index[p.ID]; ok {
				m.parts[i].text = p.Text // repeated events are snapshots, not deltas
			} else {
				m.index[p.ID] = len(m.parts)
				m.parts = append(m.parts, part{p.ID, p.Text})
			}
		}
	}
	ordered := make([]*message, 0, len(byID))
	for _, m := range byID {
		ordered = append(ordered, m)
	}
	slices.SortFunc(ordered, func(a, b *message) int { return b.pos - a.pos })
	var messages []outputMessage
	remaining := outputTextLimit
	for _, m := range ordered {
		var text strings.Builder
		for _, p := range m.parts {
			// As in the final report, OpenCode's projected text parts continue earlier text.
			if text.Len() > 0 && !(strings.HasPrefix(p.id, "prt_") && strings.Contains(p.id, "_text-")) {
				text.WriteString("\n\n")
			}
			text.WriteString(p.text)
		}
		body := visibleText(approval.RedactDisplayTokens(approval.RedactRunSessionIDs(strings.TrimSpace(text.String()))))
		if body == "" {
			continue
		}
		if n := utf8.RuneCountInString(body); n > remaining {
			// Keep the newest text, including the marker within the display cap.
			start := len(body)
			for range remaining - 1 {
				_, size := utf8.DecodeLastRuneInString(body[:start])
				start -= size
			}
			body = "…" + body[start:]
		}
		messages = append(messages, outputMessage{At: m.at, Text: body})
		remaining -= utf8.RuneCountInString(body)
		if remaining == 0 || len(messages) == outputMessages {
			break
		}
	}
	slices.Reverse(messages)
	return messages, step
}

func outputToolStep(tool, status string) string {
	// Tool IDs can come from plugins. Only known names can enter the page;
	// never read arguments, results, titles, or tool error fields.
	name := "tool"
	switch tool {
	case "bash", "read", "grep", "glob", "edit", "write", "apply_patch", "task", "webfetch":
		name += ": " + tool
	}
	switch status {
	case "running":
		return "Running " + name
	case "pending":
		return "Waiting to run " + name
	default:
		return "Last " + name // a use event without a running state is not proof of a running tool
	}
}
