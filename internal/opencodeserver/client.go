// Package opencodeserver talks to one `opencode serve` process on loopback for the work loop (DEC-113):
// it creates the session, writes its instruction entries, sends messages and reads the event stream.
// It speaks only to 127.0.0.1 with the per-start password Beacon generated, and bounds what it reads.
package opencodeserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const (
	user      = "opencode"
	replyMax  = 1 << 20 // one API reply
	eventMax  = 4 << 20 // one server-sent event line; longer lines are skipped
	callLimit = 15 * time.Second
)

// Delivery is how a message enters the session: steer joins the running turn, queue waits until idle.
type Delivery string

const (
	Steer Delivery = "steer"
	Queue Delivery = "queue"
)

// Model names an OpenCode model as provider/model with an optional variant.
type Model struct {
	ID         string `json:"id"`
	ProviderID string `json:"providerID"`
	Variant    string `json:"variant,omitempty"`
}

// Client is one server's API. The zero value is not usable; use New.
type Client struct {
	base     string
	password string
	http     *http.Client
}

// New returns a client for http://127.0.0.1:port. The password is only ever sent to that origin.
func New(port int, password string) (*Client, error) {
	if port <= 0 || port > 65535 || password == "" {
		return nil, errors.New("opencode server: invalid port or password")
	}
	return &Client{base: "http://127.0.0.1:" + strconv.Itoa(port), password: password, http: &http.Client{
		// Never follow a redirect: it could carry the password elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Error is a non-success reply, with the status and no body text.
type Error struct{ Status int }

func (e Error) Error() string { return fmt.Sprintf("opencode server: HTTP %d", e.Status) }

func (c *Client) call(ctx context.Context, method, path string, body, out any) error {
	ctx, cancel := context.WithTimeout(ctx, callLimit)
	defer cancel()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return err
	}
	req.SetBasicAuth(user, c.password)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, replyMax+1))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return Error{resp.StatusCode}
	}
	if len(b) > replyMax {
		return errors.New("opencode server: reply too large")
	}
	if out == nil || len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	return json.Unmarshal(b, out)
}

// Ready reports whether the server answers authenticated requests.
func (c *Client) Ready(ctx context.Context) error {
	return c.call(ctx, http.MethodGet, "/api/info", nil, nil)
}

// SessionOptions creates the work loop's session.
type SessionOptions struct {
	Title, Agent, Directory string
	Model                   Model
}

// CreateSession creates a session and returns its ID.
func (c *Client) CreateSession(ctx context.Context, o SessionOptions) (string, error) {
	var out struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	body := map[string]any{"title": o.Title, "model": o.Model, "location": map[string]string{"directory": o.Directory}}
	if o.Agent != "" {
		body["agent"] = o.Agent // OpenCode looks up an empty name as an agent called ""
	}
	if err := c.call(ctx, http.MethodPost, "/api/session", body, &out); err != nil {
		return "", err
	}
	if !validID(out.Data.ID, "ses_") {
		return "", errors.New("opencode server: no session ID")
	}
	return out.Data.ID, nil
}

// PutInstruction sets one of the session's instruction entries; OpenCode applies it to the next step.
func (c *Client) PutInstruction(ctx context.Context, session, key, value string) error {
	if !validID(session, "ses_") || !validKey(key) {
		return errors.New("opencode server: invalid instruction entry")
	}
	return c.call(ctx, http.MethodPut, "/api/experimental/session/"+session+"/instructions/entries/"+url.PathEscape(key),
		map[string]string{"value": value}, nil)
}

// Prompt sends a message into the session and returns the message ID OpenCode assigned.
func (c *Client) Prompt(ctx context.Context, session, text string, d Delivery) (string, error) {
	if !validID(session, "ses_") || d != Steer && d != Queue {
		return "", errors.New("opencode server: invalid message")
	}
	var out struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := c.call(ctx, http.MethodPost, "/api/session/"+session+"/prompt", map[string]any{"text": text, "delivery": d}, &out); err != nil {
		return "", err
	}
	if !validID(out.Data.ID, "msg_") {
		return "", errors.New("opencode server: no message ID")
	}
	return out.Data.ID, nil
}

// Interrupt stops the session's current turn.
func (c *Client) Interrupt(ctx context.Context, session string) error {
	if !validID(session, "ses_") {
		return errors.New("opencode server: invalid session")
	}
	return c.call(ctx, http.MethodPost, "/api/session/"+session+"/interrupt", map[string]any{}, nil)
}

func validID(id, prefix string) bool {
	if len(id) <= len(prefix) || len(id) > 100 || id[:len(prefix)] != prefix {
		return false
	}
	for _, r := range id[len(prefix):] {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func validKey(key string) bool {
	if key == "" || len(key) > 64 {
		return false
	}
	for _, r := range key {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// Events reads the server's event stream until ctx ends or the stream closes, passing the session's
// transcript entries to fn in order. connected, if not nil, is called once the stream is open: the server
// does not replay earlier events, so send a message only after it.
func (c *Client) Events(ctx context.Context, session string, fn func(Entry), connected func()) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/event", nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(user, c.password)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Error{resp.StatusCode}
	}
	if connected != nil {
		connected()
	}
	p := newParser(session)
	r := bufio.NewReaderSize(resp.Body, 64<<10)
	for {
		line, err := readLine(r)
		if len(line) > 0 {
			if data, ok := bytes.CutPrefix(line, []byte("data:")); ok {
				for _, e := range p.event(bytes.TrimSpace(data)) {
					fn(e)
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
}

// readLine returns one line without its newline. A line longer than eventMax is drained and skipped.
func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > eventMax {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.ReadSlice('\n')
			}
			return nil, err
		}
		line = append(line, chunk...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return bytes.TrimRight(line, "\r\n"), err
		}
	}
}
