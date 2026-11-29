package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

const pilotInitialize = `{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
`
const pilotPrompt = "  Fixture: preserve \"quotes\" and \\slashes\r\n\tCafe\u0301 & <tea> 🚦\n  "
const pilotReason = "Synthetic pilot; never dispatch this run."
const pilotOrigin = "https://beacon.fixture.ts.net" // configured in fixture settings, never contacted

func pilotSettings(t *testing.T, dir string) approval.Origin {
	t.Helper()
	o, err := approval.ParseOrigin(pilotOrigin, "fixture@example.test")
	must(t, err)
	must(t, localstate.Save(dir, o))
	return o
}

func pilotSocket(t *testing.T) (string, *approval.Journal) {
	t.Helper()
	dir := previewTemp(t)
	j, err := approval.OpenJournal(dir, time.Now(), "")
	must(t, err)
	t.Cleanup(func() { must(t, j.Close()) })
	s, err := actsocket.Listen(dir, j, actsocket.Options{Origin: pilotSettings(t, dir), Enabled: []approval.Action{approval.Run}})
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- s.Serve(t.Context()) }()
	t.Cleanup(func() {
		must(t, s.Close())
		must(t, <-done)
	})
	return dir, j // no review handler, runner, provider or delivery worker
}

func pilotCall(t *testing.T, id, name string, args approval.Object) string {
	t.Helper()
	b, err := json.Marshal(approval.Object{"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": approval.Object{"name": name, "arguments": args}})
	must(t, err)
	return string(b) + "\n"
}

func runPilot(t *testing.T, dir, receipts, session, input string) map[string]approval.Object {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "signal-mcp", "--state-dir", dir,
		"--receipts-dir", receipts, "--checkout", "fixture-work", "--model", "fake/model", "--session", session)
	cmd.Env = []string{"HOME=" + t.TempDir(), "GORACE=atexit_sleep_ms=0"}
	cmd.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil || stderr.Len() != 0 {
		t.Fatalf("pilot failed: %v; stderr: %s", err, &stderr)
	}
	return pilotReplies(t, string(out))
}

func pilotReplies(t *testing.T, out string) map[string]approval.Object {
	t.Helper()
	replies := make(map[string]approval.Object)
	for line := range strings.SplitSeq(strings.TrimSuffix(out, "\n"), "\n") {
		o, err := approval.ParseObject([]byte(line))
		must(t, err)
		id, ok := o["id"].(string)
		if !ok || o["jsonrpc"] != "2.0" || replies[id] != nil {
			t.Fatalf("unexpected reply: %s", line)
		}
		replies[id] = o
	}
	return replies
}

func pilotText(t *testing.T, reply approval.Object, failed bool) string {
	t.Helper()
	r, ok := reply["result"].(approval.Object)
	if !ok || r["isError"] != failed {
		t.Fatalf("unexpected MCP tool result: %v", reply)
	}
	blocks := r["content"].([]any)
	return blocks[0].(approval.Object)["text"].(string)
}

func expectPilotReceipt(t *testing.T, reply, want approval.Object) {
	t.Helper()
	b, err := json.Marshal(want)
	must(t, err)
	if got := pilotText(t, reply, false); got != string(b) {
		t.Fatalf("receipt %s, want %s", got, b)
	}
}

func pilotReceiptFile(t *testing.T, dir string) (string, approval.Object) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	must(t, err)
	if len(files) != 1 {
		t.Fatalf("expected one receipt file, got %d", len(files))
	}
	_, err = approval.CheckPrivate(files[0], 0o600)
	must(t, err)
	b, err := os.ReadFile(files[0])
	must(t, err)
	o, err := approval.ParseObject(b)
	must(t, err)
	return files[0], o
}

func TestSignalMCPPilot(t *testing.T) {
	dir, j := pilotSocket(t)
	receipts := previewTemp(t)
	args := approval.Object{"prompt": pilotPrompt, "reason": pilotReason}
	send := pilotCall(t, "send", "propose_agent_run", args)
	before := pilotCall(t, "before", "propose_agent_run", args)
	get := pilotCall(t, "read", "get_run_receipt", approval.Object{})
	spoof := pilotCall(t, "spoof", "propose_agent_run", approval.Object{"prompt": pilotPrompt, "reason": pilotReason,
		"checkout": "other", "model": "other/model", "session": "pilot-other", "op": "approve"})
	handoff := pilotCall(t, "handoff", "propose_agent_run", approval.Object{"prompt": pilotPrompt, "reason": pilotReason,
		"review_url": pilotOrigin + "/open?code=fixture", "runner_id": "run_caller", "proposal_id": "apr_caller"})
	notification := strings.Replace(send, `"id":"send",`, "", 1) // identical tool args without an ID
	list := `{"jsonrpc":"2.0","id":"list","method":"tools/list"}` + "\n"
	o := runPilot(t, dir, receipts, "pilot-fixture", before+pilotInitialize+list+spoof+handoff+notification+send+get+send[:len(send)-1])
	result := o["list"]["result"].(approval.Object)["tools"].([]any)
	if len(result) != 2 || result[0].(approval.Object)["name"] != "propose_agent_run" ||
		result[1].(approval.Object)["name"] != "get_run_receipt" {
		t.Fatal("unexpected tool surface", result)
	}
	if len(o) != 7 || o["before"]["error"] == nil || pilotText(t, o["spoof"], true) != "invalid_arguments" ||
		pilotText(t, o["handoff"], true) != "invalid_arguments" {
		t.Fatal("unexpected replies to listing, notification or binding override")
	}
	text := pilotText(t, o["send"], false)
	p, err := approval.ParseObject([]byte(text))
	must(t, err)
	id, _ := p["proposal_id"].(string)
	if !approval.ValidID(id, "apr") {
		t.Fatalf("bad creation receipt: %s", text)
	}
	link := pilotOrigin + "/p/" + id
	want := approval.Object{"proposal_id": id, "review_url": link, "submission": "recorded", "status": "pending", "version": 1}
	expectPilotReceipt(t, o["send"], want)
	expectPilotReceipt(t, o["read"], want)
	pending, err := j.Pending(time.Now())
	must(t, err)
	if len(pending) != 1 {
		t.Fatalf("expected exactly one fixture proposal, got %d", len(pending))
	}
	v := pending[0]
	if v.ID != id || v.Type != approval.Run || v.Session != "pilot-fixture" || v.Agent != "signal-mcp" || v.Context != "" ||
		v.Peer.RunID != "" || v.Params["checkout"] != "fixture-work" || v.Params["model"] != "fake/model" ||
		v.Params["prompt"] != pilotPrompt || v.Reason != pilotReason {
		t.Fatalf("unexpected durable proposal: %+v", v)
	}
	path, stored := pilotReceiptFile(t, receipts)
	if len(stored) != 8 || stored["proposal_id"] != id || stored["review_url"] != link ||
		!approval.ValidID(v.RunnerID, "run") || stored["runner_id"] != v.RunnerID {
		t.Fatalf("receipt did not preserve exactly the Beacon handoff: %v", stored)
	}
	t.Logf("wire tools/call: %s", strings.TrimSpace(send))
	t.Logf("receipt: %s; exact journal prompt (%d bytes): %q", text, len(pilotPrompt), v.Params["prompt"])

	// A separate stdio process using the same shared, unattributed Beacon socket cannot supply that ID.
	foreign := pilotCall(t, "foreign", "get_run_receipt", approval.Object{"id": id, "review_url": link, "runner_id": v.RunnerID})
	approve := pilotCall(t, "approve", "approve", approval.Object{"id": id})
	o = runPilot(t, dir, receipts, "pilot-other", pilotInitialize+foreign+approve+get)
	if pilotText(t, o["foreign"], true) != "invalid_arguments" || pilotText(t, o["approve"], true) != "unknown_tool" ||
		pilotText(t, o["read"], false) != `{"submission":"not_submitted"}` {
		t.Fatal("another session could see or mutate the proposal")
	}

	// A fake operator changes status in the journal, not through the adapter. Restarting the
	// original stdio process reads current status using its durable ID even without a caller ID.
	must(t, j.Decline(id, "fixture decline", time.Now()))
	want["status"], want["version"] = "declined", 2
	checkRestart := func(t *testing.T) {
		t.Helper()
		o := runPilot(t, dir, receipts, "pilot-fixture", pilotInitialize+get+send)
		expectPilotReceipt(t, o["read"], want)
		if !strings.HasPrefix(pilotText(t, o["send"], true), "submission_already_attempted") {
			t.Fatal("restart did not retain the one-shot limit")
		}
	}
	checkRestart(t)
	_, after := pilotReceiptFile(t, receipts)
	if after["runner_id"] != v.RunnerID || after["review_url"] != link {
		t.Fatal("restart changed the handoff on disk")
	}
	delete(want, "review_url")
	t.Run("changed_origin", func(t *testing.T) {
		o, err := approval.ParseOrigin(approval.LocalOrigin, "")
		must(t, err)
		must(t, localstate.Save(dir, o))
		checkRestart(t) // the stored link is no longer on the configured origin
	})
	pilotSettings(t, dir)
	writeReceipt := func(t *testing.T) {
		t.Helper()
		b, err := json.Marshal(stored)
		must(t, err)
		must(t, approval.WritePrivate(path, b))
	}
	t.Run("mismatched_stored_path", func(t *testing.T) {
		stored["review_url"] = link + "/extra"
		writeReceipt(t)
		checkRestart(t)
	})
	t.Run("old_receipt", func(t *testing.T) {
		delete(stored, "review_url")
		delete(stored, "runner_id")
		writeReceipt(t)
		checkRestart(t) // no link synthesized from the stored proposal ID
	})
}

// Only the fixture socket is bound, never the review port.
func pilotListener(t *testing.T, dir string) *net.UnixListener {
	t.Helper()
	run := filepath.Join(dir, "run")
	must(t, os.Mkdir(run, 0o700))
	path := filepath.Join(run, "act.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	must(t, err)
	t.Cleanup(func() { _ = l.Close() })
	must(t, os.Chmod(path, 0o600))
	must(t, l.SetDeadline(time.Now().Add(10*time.Second)))
	return l
}

func TestSignalMCPIncompleteHandoff(t *testing.T) {
	const id = "apr_01m7wyd4m0f858m2ga1850m2ga"
	const runner = "run_01m7wyd4m0f858m2ga1850m2gb"
	const link = pilotOrigin + "/p/" + id
	for _, tc := range []struct {
		name                string
		url, run            any
		wantReview, wantRun bool
		missingSettings     bool
	}{
		{"missing_fields", nil, nil, false, false, false},
		{"link_only", link, nil, true, false, false},
		{"invalid_runner", link, "run_invalid", true, false, false},
		{"wrong_types", int64(1), []any{runner}, false, false, false},
		{"wrong_origin", "https://other.fixture.ts.net/p/" + id, runner, false, true, false},
		{"wrong_proposal", pilotOrigin + "/p/apr_01m7wyd4m0f858m2ga1850m2gb", runner, false, true, false},
		{"sign_in", pilotOrigin + "/open?code=fixture", runner, false, true, false},
		{"query", link + "?code=fixture", runner, false, true, false},
		{"fragment", link + "#", runner, false, true, false},
		{"encoded_path", pilotOrigin + "/%70/" + id, runner, false, true, false},
		{"missing_settings", approval.LocalOrigin + "/p/" + id, runner, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, receipts := previewTemp(t), previewTemp(t)
			if !tc.missingSettings {
				pilotSettings(t, dir)
			}
			l := pilotListener(t, dir)
			done := make(chan error, 1)
			go func() {
				done <- servePilotProposal(l, func(approval.Object) (approval.Object, error) {
					reply := approval.Object{"id": id, "status": "pending", "version": 1, "code": "not-for-the-session"}
					if tc.url != nil {
						reply["review_url"] = tc.url
					}
					if tc.run != nil {
						reply["runner_id"] = tc.run
					}
					return reply, nil
				})
			}()
			send := pilotCall(t, "send", "propose_agent_run", approval.Object{"reason": pilotReason, "prompt": pilotPrompt})
			o := runPilot(t, dir, receipts, "pilot-incomplete", pilotInitialize+send)
			must(t, <-done)
			want := approval.Object{"proposal_id": id, "submission": "recorded", "status": "pending", "version": 1}
			if tc.wantReview {
				want["review_url"] = link
			}
			expectPilotReceipt(t, o["send"], want)
			_, stored := pilotReceiptFile(t, receipts)
			var wantRunner any
			if tc.wantRun {
				wantRunner = runner
			}
			if stored["proposal_id"] != id || stored["review_url"] != want["review_url"] || stored["runner_id"] != wantRunner || stored["code"] != nil {
				t.Fatalf("wrong durable handoff: %v", stored)
			}
			// With the socket gone, the handoff still belongs to the known proposal, but status is unavailable.
			must(t, l.Close())
			get := pilotCall(t, "read", "get_run_receipt", approval.Object{})
			o = runPilot(t, dir, receipts, "pilot-incomplete", pilotInitialize+get+send)
			delete(want, "status")
			delete(want, "version")
			want["readback"] = "unavailable"
			expectPilotReceipt(t, o["read"], want)
			if !strings.HasPrefix(pilotText(t, o["send"], true), "submission_already_attempted") {
				t.Fatal("an incomplete handoff reopened the proposal slot")
			}
		})
	}
}

func TestSignalMCPLostBeaconReply(t *testing.T) {
	dir, j := pilotSocket(t)
	proxy, receipts := previewTemp(t), previewTemp(t)
	pilotSettings(t, proxy)
	l := pilotListener(t, proxy)
	done := make(chan error, 1)
	go func() {
		done <- servePilotProposal(l, func(request approval.Object) (approval.Object, error) {
			return nil, dropPilotReply(t.Context(), receipts, dir, request)
		})
	}()

	send := pilotCall(t, "send", "propose_agent_run", approval.Object{"reason": pilotReason, "prompt": pilotPrompt})
	get := pilotCall(t, "read", "get_run_receipt", approval.Object{})
	o := runPilot(t, proxy, receipts, "pilot-lost", pilotInitialize+send)
	must(t, <-done)
	if got := pilotText(t, o["send"], false); got != `{"submission":"unknown"}` {
		t.Fatalf("lost reply was not uncertain: %s", got)
	}
	o = runPilot(t, proxy, receipts, "pilot-lost", pilotInitialize+get+send)
	if pilotText(t, o["read"], false) != `{"submission":"unknown"}` ||
		!strings.HasPrefix(pilotText(t, o["send"], true), "submission_already_attempted") {
		t.Fatal("restart did not preserve the uncertain submission")
	}
	must(t, l.SetDeadline(time.Now().Add(50*time.Millisecond)))
	if c, err := l.AcceptUnix(); err == nil {
		c.Close()
		t.Fatal("restart contacted the socket without a receipt ID")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	pending, err := j.Pending(time.Now())
	must(t, err)
	if len(pending) != 1 || pending[0].Params["prompt"] != pilotPrompt || pending[0].Session != "pilot-lost" {
		t.Fatal("expected one exact proposal despite the dropped reply")
	}
	t.Log("Beacon journaled one proposal; the reply was dropped. Restart returned unknown and opened no second socket connection.")
}

func servePilotProposal(l *net.UnixListener, respond func(approval.Object) (approval.Object, error)) error {
	c, err := l.AcceptUnix()
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	line, err := bufio.NewReaderSize(c, actsocket.FrameMax).ReadSlice('\n')
	if err != nil {
		return err
	}
	request, err := approval.ParseObject(line)
	if err != nil || request["op"] != "propose" || request["type"] != "agent.run" {
		return errors.New("expected one agent.run proposal")
	}
	reply, err := respond(request)
	if err != nil || reply == nil {
		return err // nil reply closes the connection without forwarding anything
	}
	return json.NewEncoder(c).Encode(reply)
}

func dropPilotReply(ctx context.Context, receipts, backend string, request approval.Object) error {
	paths, err := filepath.Glob(filepath.Join(receipts, "*.json"))
	if err != nil || len(paths) != 1 {
		return errors.New("submission reached the socket without a receipt file")
	}
	if _, err := approval.CheckPrivate(paths[0], 0o600); err != nil {
		return err
	}
	b, err := os.ReadFile(paths[0])
	if err != nil {
		return err
	}
	marker, err := approval.ParseObject(b)
	if err != nil || len(marker) != 5 || marker["session"] != "pilot-lost" || marker["proposal_id"] != nil {
		return errors.New("pre-send receipt should bind the session without storing request content or an outcome")
	}
	reply, err := actsocket.Call(ctx, backend, request, 0)
	if err != nil {
		return err
	}
	o, err := approval.ParseObject(reply)
	if err != nil || o["status"] != "pending" {
		return errors.New("fixture Beacon did not accept the proposal")
	}
	return nil
}
