// Package compass hands what a source read to the person's local Compass program (DEC-148). It opens no network
// connection and reads no credential.
package compass

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/slack"
	"github.com/CrossTerra/beacon/internal/source"
)

// Kinds are the source kinds Compass gets.
var Kinds = []string{"slack", "github"}

// Batch is one JSON object for compass ingest.
type Batch struct {
	Source   string  `json:"source"`
	Account  string  `json:"account"`
	From     string  `json:"from"`
	Next     string  `json:"next,omitempty"`
	Events   []Event `json:"events"`
	Backfill bool    `json:"backfill,omitempty"`
	Error    string  `json:"error,omitempty"`
	Gap      string  `json:"gap,omitempty"`
}

// Event is one change, with its full text.
type Event struct {
	Key        string            `json:"key"`
	Object     string            `json:"object"`
	Subject    string            `json:"subject"`
	Type       string            `json:"type"`
	OccurredAt time.Time         `json:"occurred_at"`
	Actor      string            `json:"actor,omitempty"`
	Title      string            `json:"title,omitempty"`
	Body       string            `json:"body,omitempty"`
	URL        string            `json:"url,omitempty"`
	References []string          `json:"references,omitempty"`
	State      map[string]string `json:"state,omitempty"`
	ObservedAt *time.Time        `json:"observed_at,omitempty"`
}

// Position is where a source's next read starts. Compass keeps it, so it moves only with the events it covers, and
// never touches the cursors beacon run uses.
type Position struct {
	Cursor []byte    `json:"cursor"`
	Synced time.Time `json:"synced"`
}

// ParsePosition reads what Compass kept. "" is a source it has never had.
func ParsePosition(text string) (Position, error) {
	var p Position
	if text == "" {
		return p, nil
	}
	if err := json.Unmarshal([]byte(text), &p); err != nil {
		return p, errors.New("compass holds a position Beacon can't read")
	}
	return p, nil
}

func (p Position) String() string {
	data, _ := json.Marshal(p)
	return string(data)
}

// Events turns a source's items into events. A snapshot or a resolution only restates another item for Signal's rules,
// so neither is an event here.
func Events(kind string, items []source.Item) []Event {
	events := []Event{}
	for _, it := range items {
		if it.Covers != "" || it.IsResolution() {
			continue
		}
		e := Event{Key: it.Key, Object: it.Key, Subject: it.Subject, Type: kind + "." + it.Type, OccurredAt: it.OccurredAt,
			Actor: it.Actor, Title: it.EventTitle, Body: it.Fields["body"], URL: it.Fields["url"],
			References: it.References, State: it.State, ObservedAt: it.ObservedAt}
		if kind == "slack" {
			slackEvent(&e, it)
		} else if title := it.Fields["title"]; title != "" {
			e.Title += ": " + title
		}
		if e.Body != "" {
			// Sources key a message by its id alone. An edit is another version, so the text is part of the key.
			sum := sha256.Sum256([]byte(e.Body))
			e.Key += ":" + hex.EncodeToString(sum[:6])
		}
		events = append(events, e)
	}
	return events
}

// slackLabel is the name Slack's search puts in a mention and its other reads leave out.
var slackLabel = regexp.MustCompile(`<([@#!][^|>]+)\|[^>]*>`)

func slackEvent(e *Event, it source.Item) {
	f := it.Fields
	e.Object = f["channel"] + ":" + f["ts"]
	e.URL = f["permalink"]
	e.Body = slackLabel.ReplaceAllString(e.Body, "<$1>")
	if it.Type != slack.TypeDeleted {
		// Why the person sees a message can change as they join a thread or a channel. The message doesn't.
		e.Type = "slack.message"
	}
	if name := f[slack.FieldAuthorName]; name != "" {
		e.Title += " from " + name
	}
	switch f["channel_type"] {
	case "mpim":
		if name := f[slack.FieldChannelName]; name != "" {
			e.Title += " with " + name
		}
	case "channel", "private":
		if name := f[slack.FieldChannelName]; name != "" {
			e.Title += " in #" + name
		}
		// A message moves from its channel's day to its own thread when someone replies. Compass keeps the first
		// subject it's given, so give the thread from the start.
		root := f["thread_ts"]
		if root == "" {
			root = f["ts"]
		}
		e.Subject = e.Subject[:strings.LastIndex(e.Subject, ":")+1] + root
	}
}

// Client runs the compass program.
type Client struct {
	Path string
	// Exec replaces Exec in tests.
	Exec func(ctx context.Context, path string, stdin []byte, args ...string) ([]byte, error)
}

// Ingested is what became of a batch.
type Ingested struct {
	Saved       int `json:"saved"`
	Repeated    int `json:"repeated"`
	Conflicting int `json:"conflicting"`
	Erased      int `json:"erased"`
}

// Position asks Compass where an account's next read starts.
func (c Client) Position(ctx context.Context, name, account string) (string, error) {
	var out struct {
		Position string `json:"position"`
	}
	err := c.run(ctx, nil, &out, "ingest", "--position", name, account)
	return out.Position, err
}

// Ingest saves a batch, all of it or nothing.
func (c Client) Ingest(ctx context.Context, b Batch) (Ingested, error) {
	var out Ingested
	data, err := json.Marshal(b)
	if err != nil {
		return out, err
	}
	err = c.run(ctx, data, &out, "ingest")
	return out, err
}

// maxFailure bounds how much of Compass's error is shown.
const maxFailure = 300

func (c Client) run(ctx context.Context, stdin []byte, out any, args ...string) error {
	call := c.Exec
	if call == nil {
		call = Exec
	}
	stdout, err := call(ctx, c.Path, stdin, args...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(stdout, out); err != nil {
		return errors.New("compass gave an answer Beacon can't read")
	}
	return nil
}

// Exec runs the program once and returns what it printed.
func Exec(ctx context.Context, path string, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	// Compass needs only the home directory it keeps its database in.
	cmd.Env = []string{"HOME=" + os.Getenv("HOME")}
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			return nil, fmt.Errorf("compass couldn't be run: %w", err)
		}
		text := strings.TrimPrefix(strings.TrimSpace(stderr.String()), "compass: ")
		if len(text) > maxFailure {
			text = text[:maxFailure] + "…"
		}
		return nil, fmt.Errorf("compass refused it: %s", text)
	}
	return stdout.Bytes(), nil
}
