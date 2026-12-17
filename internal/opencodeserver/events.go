package opencodeserver

import (
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"
)

// Kind is one kind of transcript entry. Reasoning and streaming deltas are not kept.
type Kind string

const (
	Text      Kind = "text"      // the agent's finished text
	ToolCall  Kind = "tool"      // a tool call and its input
	ToolEnd   Kind = "tool_end"  // a tool call's result: Status is "success" or "failed"
	Delivered Kind = "delivered" // a message entered the session
	Sent      Kind = "sent"      // a message Beacon posted, recorded by Beacon: Status is "beacon" or "person"
	State     Kind = "state"     // Status is "working", "idle", "failed" or "interrupted"
	Usage     Kind = "usage"     // Cost is the session's total so far, in US dollars
)

const entryTextMax = 8_000

// Entry is one transcript line, built only from the event stream.
type Entry struct {
	At      time.Time `json:"at"`
	Kind    Kind      `json:"kind"`
	Tool    string    `json:"tool,omitempty"`
	CallID  string    `json:"call,omitempty"`
	Text    string    `json:"text,omitempty"`
	Status  string    `json:"status,omitempty"`
	Message string    `json:"message,omitempty"` // a delivered message's ID
	Cost    float64   `json:"cost,omitempty"`
}

type parser struct {
	session string
	tools   map[string]string // call ID to tool name
}

func newParser(session string) *parser { return &parser{session: session, tools: map[string]string{}} }

type rawEvent struct {
	Type    string          `json:"type"`
	Created int64           `json:"created"`
	Data    json.RawMessage `json:"data"`
}

type eventData struct {
	SessionID string          `json:"sessionID"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	InboxID   string          `json:"inboxID"`
	Text      string          `json:"text"`
	Input     json.RawMessage `json:"input"`
	Content   []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Error any     `json:"error"`
	Cost  float64 `json:"cost"`
}

func (p *parser) event(b []byte) []Entry {
	var e rawEvent
	if json.Unmarshal(b, &e) != nil || !strings.HasPrefix(e.Type, "session.") {
		return nil
	}
	var d eventData
	if json.Unmarshal(e.Data, &d) != nil || d.SessionID != p.session {
		return nil
	}
	at := time.UnixMilli(e.Created).UTC()
	switch e.Type {
	case "session.text.ended":
		if strings.TrimSpace(d.Text) == "" {
			return nil
		}
		return []Entry{{At: at, Kind: Text, Text: clip(d.Text)}}
	case "session.tool.input.started":
		if d.ID != "" && len(p.tools) < 10_000 {
			p.tools[d.ID] = clip(d.Name)
		}
	case "session.tool.called":
		return []Entry{{At: at, Kind: ToolCall, Tool: p.tools[d.ID], CallID: d.ID, Text: clip(string(d.Input))}}
	case "session.tool.success", "session.tool.failed":
		status := "success"
		if e.Type == "session.tool.failed" {
			status = "failed"
		}
		var out []string
		for _, c := range d.Content {
			if c.Type == "text" {
				out = append(out, c.Text)
			}
		}
		if status == "failed" && len(out) == 0 && d.Error != nil {
			b, _ := json.Marshal(d.Error)
			out = append(out, string(b))
		}
		tool := p.tools[d.ID]
		delete(p.tools, d.ID)
		return []Entry{{At: at, Kind: ToolEnd, Tool: tool, CallID: d.ID, Status: status, Text: clip(strings.Join(out, "\n"))}}
	case "session.inbox.delivered":
		return []Entry{{At: at, Kind: Delivered, Message: d.InboxID}}
	case "session.execution.started":
		return []Entry{{At: at, Kind: State, Status: "working"}}
	case "session.execution.succeeded":
		return []Entry{{At: at, Kind: State, Status: "idle"}}
	case "session.execution.failed":
		var detail string
		if d.Error != nil {
			b, _ := json.Marshal(d.Error)
			detail = clip(string(b))
		}
		return []Entry{{At: at, Kind: State, Status: "failed", Text: detail}}
	case "session.execution.interrupted":
		return []Entry{{At: at, Kind: State, Status: "interrupted"}}
	case "session.usage.updated":
		return []Entry{{At: at, Kind: Usage, Cost: d.Cost}}
	}
	return nil
}

// clip keeps valid UTF-8 and at most entryTextMax characters.
func clip(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if utf8.RuneCountInString(s) <= entryTextMax {
		return s
	}
	return string([]rune(s)[:entryTextMax]) + "…"
}
