package opencodeserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const session = "ses_d82c625a7ffe1oFLh1ynZ79Tai"

type fake struct {
	mu       sync.Mutex
	requests []string
	bodies   map[string]map[string]any
	events   []string
}

func (f *fake) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "opencode" || p != "fixture-password" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path)
		var body map[string]any
		if r.Body != nil {
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &body)
		}
		f.bodies[r.Method+" "+r.URL.Path] = body
		f.mu.Unlock()
		switch {
		case r.URL.Path == "/api/info":
			fmt.Fprint(w, `{"version":"2.2.6"}`)
		case r.Method == "POST" && r.URL.Path == "/api/session":
			fmt.Fprintf(w, `{"data":{"id":%q,"agent":"loop"}}`, session)
		case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/api/experimental/session/"+session+"/instructions/entries/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == "POST" && r.URL.Path == "/api/session/"+session+"/prompt":
			fmt.Fprint(w, `{"data":{"id":"msg_27d39fe59001u0m74nYVOT2gjo","delivery":"steer"}}`)
		case r.Method == "POST" && r.URL.Path == "/api/session/"+session+"/interrupt":
			fmt.Fprint(w, `{"data":true}`)
		case r.URL.Path == "/api/redirect":
			http.Redirect(w, r, "http://example.test/", http.StatusFound)
		case r.URL.Path == "/api/event":
			w.Header().Set("Content-Type", "text/event-stream")
			for _, e := range f.events {
				fmt.Fprintf(w, "data: %s\n\n", e)
			}
			fmt.Fprint(w, ": heartbeat\n\n")
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func serve(t *testing.T, f *fake) *Client {
	t.Helper()
	f.bodies = map[string]map[string]any{}
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	n, _ := strconv.Atoi(port)
	c, err := New(n, "fixture-password")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestClientCallsTheServer(t *testing.T) {
	f := &fake{}
	c := serve(t, f)
	ctx := context.Background()
	if err := c.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	id, err := c.CreateSession(ctx, SessionOptions{Title: "Work loop", Agent: "loop", Directory: "/work/playbook",
		Model: Model{ID: "claude-x", ProviderID: "anthropic"}})
	if err != nil || id != session {
		t.Fatalf("CreateSession = %q, %v", id, err)
	}
	body := f.bodies["POST /api/session"]
	if body["agent"] != "loop" || body["location"].(map[string]any)["directory"] != "/work/playbook" ||
		body["model"].(map[string]any)["providerID"] != "anthropic" {
		t.Fatalf("session body %v", body)
	}
	if _, err := c.CreateSession(ctx, SessionOptions{Title: "Work loop", Directory: "/w", Model: Model{ID: "x", ProviderID: "p"}}); err != nil {
		t.Fatal(err)
	}
	if _, present := f.bodies["POST /api/session"]["agent"]; present {
		t.Fatal("sent an empty agent name")
	}
	if err := c.PutInstruction(ctx, id, "person", "End with BANANA."); err != nil {
		t.Fatal(err)
	}
	if got := f.bodies["PUT /api/experimental/session/"+session+"/instructions/entries/person"]; got["value"] != "End with BANANA." {
		t.Fatalf("instruction body %v", got)
	}
	msg, err := c.Prompt(ctx, id, "Look at the queue.", Steer)
	if err != nil || msg != "msg_27d39fe59001u0m74nYVOT2gjo" {
		t.Fatalf("Prompt = %q, %v", msg, err)
	}
	if got := f.bodies["POST /api/session/"+session+"/prompt"]; got["delivery"] != "steer" || got["text"] != "Look at the queue." {
		t.Fatalf("prompt body %v", got)
	}
	if err := c.Interrupt(ctx, id); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []func() error{
		func() error { return c.PutInstruction(ctx, id, "../x", "v") },
		func() error { return c.PutInstruction(ctx, "ses_../x", "k", "v") },
		func() error { _, err := c.Prompt(ctx, id, "x", Delivery("now")); return err },
		func() error { return c.Interrupt(ctx, "nope") },
	} {
		if bad() == nil {
			t.Error("an invalid call was sent")
		}
	}
}

func TestClientRefusesAWrongPasswordAndRedirects(t *testing.T) {
	f := &fake{}
	c := serve(t, f)
	c.password = "wrong"
	var e Error
	if err := c.Ready(context.Background()); !errors.As(err, &e) || e.Status != http.StatusUnauthorized {
		t.Fatalf("wrong password: %v", err)
	}
	c.password = "fixture-password"
	if err := c.call(context.Background(), "GET", "/api/redirect", nil, nil); !errors.As(err, &e) || e.Status != http.StatusFound {
		t.Fatalf("followed a redirect: %v", err)
	}
	if _, err := New(0, "x"); err == nil {
		t.Fatal("accepted port 0")
	}
	if _, err := New(4096, ""); err == nil {
		t.Fatal("accepted an empty password")
	}
}

func TestEventsBuildTheTranscript(t *testing.T) {
	ev := func(typ string, data string) string {
		return fmt.Sprintf(`{"id":"evt_1","created":1797397274365,"type":%q,"data":%s}`, typ, data)
	}
	s := `"sessionID":"` + session + `"`
	f := &fake{events: []string{
		`{"id":"evt_0","type":"server.connected","data":{}}`,
		ev("session.execution.started", `{`+s+`}`),
		ev("session.inbox.delivered", `{`+s+`,"inboxID":"msg_27d39db4e001cACr7pd8kw8QmD"}`),
		ev("session.reasoning.ended", `{`+s+`,"text":"private thoughts"}`),
		ev("session.tool.input.started", `{`+s+`,"id":"toolu_1","name":"shell"}`),
		ev("session.tool.called", `{`+s+`,"id":"toolu_1","input":{"command":"gh pr view 7"}}`),
		ev("session.tool.success", `{`+s+`,"id":"toolu_1","content":[{"type":"text","text":"stub gh ran\n"}]}`),
		ev("session.tool.input.started", `{`+s+`,"id":"toolu_2","name":"shell"}`),
		ev("session.tool.called", `{`+s+`,"id":"toolu_2","input":{"command":"gh pr merge 7"}}`),
		ev("session.tool.failed", `{`+s+`,"id":"toolu_2","error":{"type":"permission.rejected","message":"The person declined this command."}}`),
		ev("session.text.delta", `{`+s+`,"delta":"partial"}`),
		ev("session.text.ended", `{`+s+`,"text":"Done.\nBANANA"}`),
		ev("session.usage.updated", `{`+s+`,"cost":0.0123}`),
		ev("session.execution.succeeded", `{`+s+`}`),
		ev("session.text.ended", `{"sessionID":"ses_other","text":"another session"}`),
		`not json`,
	}}
	c := serve(t, f)
	var got []Entry
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	connected := false
	if err := c.Events(ctx, session, func(e Entry) { got = append(got, e) }, func() { connected = true }); err != nil || !connected {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range got {
		kinds = append(kinds, string(e.Kind)+":"+e.Status+e.Tool)
	}
	want := []string{"state:working", "delivered:", "tool:shell", "tool_end:successshell", "tool:shell", "tool_end:failedshell", "text:", "usage:", "state:idle"}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Fatalf("kinds %v, want %v", kinds, want)
	}
	if got[2].Text != `{"command":"gh pr view 7"}` || got[3].Text != "stub gh ran\n" || !strings.Contains(got[5].Text, "declined") ||
		got[6].Text != "Done.\nBANANA" || got[7].Cost != 0.0123 || got[1].Message != "msg_27d39db4e001cACr7pd8kw8QmD" {
		t.Fatalf("entries %+v", got)
	}
	for _, e := range got {
		if strings.Contains(e.Text, "private thoughts") || strings.Contains(e.Text, "another session") {
			t.Fatal("kept reasoning or another session's text")
		}
	}
}

func TestClipAndLongLines(t *testing.T) {
	long := strings.Repeat("é", entryTextMax+5)
	if c := clip(long); len([]rune(c)) != entryTextMax+1 {
		t.Fatalf("clip kept %d characters", len([]rune(c)))
	}
	if clip("a\xffb") != "a\uFFFDb" {
		t.Fatal("invalid UTF-8 kept")
	}
}

func TestOverlongEventLineIsSkipped(t *testing.T) {
	s := `"sessionID":"` + session + `"`
	huge := fmt.Sprintf(`{"type":"session.text.ended","created":1,"data":{%s,"text":%q}}`, s, strings.Repeat("x", eventMax))
	f := &fake{events: []string{huge, fmt.Sprintf(`{"type":"session.execution.succeeded","created":1,"data":{%s}}`, s)}}
	c := serve(t, f)
	var got []Entry
	if err := c.Events(context.Background(), session, func(e Entry) { got = append(got, e) }, nil); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Kind != State || got[0].Status != "idle" {
		t.Fatalf("entries %+v", got)
	}
}
