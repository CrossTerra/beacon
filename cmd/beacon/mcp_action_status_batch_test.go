package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
)

func mcpStatusBatch(wait any, entries ...approval.Object) approval.Object {
	list := make([]any, len(entries))
	for i, e := range entries {
		list[i] = e
	}
	args := approval.Object{"proposals": list}
	if wait != nil {
		args["wait"] = wait
	}
	return args
}

func mcpStatusEntry(id string, after int64) approval.Object {
	return approval.Object{"proposal_id": id, "after": after}
}

func addMCPRun(t *testing.T, j *approval.Journal, runID string) approval.Proposal {
	t.Helper()
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: mcpRunArgs()["params"].(approval.Object)},
		approval.PeerLabel{RunID: runID}, signalSetupTime)
	must(t, err)
	return p
}

func TestMCPActionStatusFollowsManyProposals(t *testing.T) {
	dir, j, _ := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.Run}})
	status := func(args approval.Object) approval.Object {
		return callMCPAction(t.Context(), dir, mcpActionStatus, "fixture", args)
	}
	single := func(id string) approval.Object { return status(approval.Object{"proposal_id": id}) }
	a, b, c := addMCPRun(t, j, ""), addMCPRun(t, j, ""), addMCPRun(t, j, "")
	foreign := addMCPRun(t, j, mcpTestRun)
	want := func(got approval.Object, ids ...string) {
		t.Helper()
		entries := make([]approval.Object, len(ids))
		for i, id := range ids {
			entries[i] = single(id)
		}
		if !reflect.DeepEqual(got, approval.Object{"proposals": entries}) {
			t.Fatalf("got %v\nwant %v", got, entries)
		}
	}
	if single(foreign.ID)["error"] != "not_found" {
		t.Fatal("another peer's proposal is visible")
	}

	// Each entry is what a single call returns, in the order given.
	want(status(mcpStatusBatch(int64(0), mcpStatusEntry(c.ID, 0), mcpStatusEntry(foreign.ID, 0), mcpStatusEntry(a.ID, 0))), c.ID, foreign.ID, a.ID)
	want(status(mcpStatusBatch(nil, approval.Object{"proposal_id": b.ID}, mcpStatusEntry(a.ID, 1))), b.ID, a.ID)

	// Returns on the first change to any of them; the error entry does not end the wait.
	done := make(chan approval.Object, 1)
	go func() {
		done <- status(mcpStatusBatch(int64(40), mcpStatusEntry(a.ID, 1), mcpStatusEntry(foreign.ID, 0), mcpStatusEntry(b.ID, 1), mcpStatusEntry(c.ID, 1)))
	}()
	select {
	case got := <-done:
		t.Fatalf("an unchanged set returned early: %v", got)
	case <-time.After(500 * time.Millisecond):
	}
	_, err := j.Withdraw(c.ID, "", signalSetupTime)
	must(t, err)
	select {
	case got := <-done:
		want(got, a.ID, foreign.ID, b.ID, c.ID)
		if got["proposals"].([]approval.Object)[3]["version"] != int64(2) {
			t.Fatal("the change was not returned")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the change did not end the wait")
	}

	// An unchanged set waits for its deadline.
	start := time.Now()
	got := status(mcpStatusBatch(int64(1), mcpStatusEntry(a.ID, 1), mcpStatusEntry(foreign.ID, 0)))
	if time.Since(start) < time.Second {
		t.Fatal("an unchanged set did not wait")
	}
	want(got, a.ID, foreign.ID)

	many := make([]approval.Object, actsocket.MaxStatusBatch+1)
	for i := range many {
		many[i] = mcpStatusEntry(fmt.Sprintf("apr_01m6a6ft00e81840g2081040%02d", i), 0)
	}
	for name, args := range map[string]approval.Object{
		"21 ids":        mcpStatusBatch(int64(0), many...),
		"none":          mcpStatusBatch(int64(0)),
		"duplicate":     mcpStatusBatch(int64(0), mcpStatusEntry(a.ID, 0), mcpStatusEntry(a.ID, 1)),
		"string entry":  {"proposals": []any{a.ID}},
		"not a list":    {"proposals": a.ID},
		"null":          {"proposals": nil},
		"bad id":        mcpStatusBatch(int64(0), mcpStatusEntry("apr_wrong", 0)),
		"negative":      mcpStatusBatch(int64(0), mcpStatusEntry(a.ID, -1)),
		"string after":  mcpStatusBatch(int64(0), approval.Object{"proposal_id": a.ID, "after": "1"}),
		"extra key":     mcpStatusBatch(int64(0), approval.Object{"proposal_id": a.ID, "wait": int64(1)}),
		"socket key":    mcpStatusBatch(int64(0), approval.Object{"id": a.ID}),
		"mixed":         {"proposal_id": a.ID, "proposals": []any{mcpStatusEntry(b.ID, 0)}},
		"mixed after":   {"after": int64(0), "proposals": []any{mcpStatusEntry(b.ID, 0)}},
		"long wait":     mcpStatusBatch(int64(41), mcpStatusEntry(a.ID, 0)),
		"negative wait": mcpStatusBatch(int64(-1), mcpStatusEntry(a.ID, 0)),
	} {
		if got := status(args); got["error"] != "invalid" || got["proposals"] != nil {
			t.Errorf("%s: %v", name, got)
		}
	}
	want(status(mcpStatusBatch(int64(0), many[:actsocket.MaxStatusBatch]...)), func() []string {
		ids := make([]string, actsocket.MaxStatusBatch)
		for i := range ids {
			ids[i] = many[i]["proposal_id"].(string)
		}
		return ids
	}()...)

	// The single-proposal form is unchanged.
	if got := status(approval.Object{"proposal_id": a.ID, "wait": int64(1), "after": int64(1)}); got["version"] != int64(1) || got["proposal_id"] != a.ID {
		t.Fatal(got)
	}
}

func TestMCPActionStatusBatchKeepsSupervisedScope(t *testing.T) {
	dir, j, _ := mcpActFixture(t, actsocket.Options{Enabled: []approval.Action{approval.Run, approval.Rules},
		Attribute: func(int) (string, error) { return mcpTestRun, nil }})
	status := func(args approval.Object) approval.Object {
		return callMCPAction(t.Context(), dir, mcpActionStatus, "fixture", args)
	}
	rules, err := j.Add(approval.Request{Type: approval.Rules, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"base": strings.Repeat("a", 64), "rules": "rules: []\n", "private": "{}",
	}}, approval.PeerLabel{RunID: mcpTestRun}, signalSetupTime)
	must(t, err)
	own, shared := addMCPRun(t, j, mcpTestRun), addMCPRun(t, j, "")
	forbidden, missing := status(approval.Object{"proposal_id": rules.ID}), status(approval.Object{"proposal_id": shared.ID})
	if forbidden["error"] != "forbidden" || missing["error"] != "not_found" {
		t.Fatalf("single calls: %v %v", forbidden, missing)
	}
	start := time.Now()
	got := status(mcpStatusBatch(int64(1), mcpStatusEntry(rules.ID, 0), mcpStatusEntry(shared.ID, 0), mcpStatusEntry(own.ID, own.Version)))
	if time.Since(start) < time.Second {
		t.Fatal("a forbidden or not_found entry ended the wait")
	}
	if want := (approval.Object{"proposals": []approval.Object{forbidden, missing, status(approval.Object{"proposal_id": own.ID})}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

// The batch waits the full 40 seconds by default, and a reply that does not
// list every requested proposal in order is not confirmed.
func TestMCPActionStatusBatchRequestAndReplyShape(t *testing.T) {
	dir := previewTemp(t)
	mcpReviewSettings(t, dir)
	run := filepath.Join(dir, "run")
	must(t, os.MkdirAll(run, 0o700))
	path := filepath.Join(run, "act.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	must(t, err)
	must(t, os.Chmod(path, 0o600))
	t.Cleanup(func() { _ = l.Close() })
	const a, b = "apr_01m6a6ft00e81840g2081040a1", "apr_01m6a6ft00e81840g2081040b2"
	frames := make(chan string, 4)
	replies := make(chan string, 4)
	go func() {
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			frames <- strings.TrimSpace(line)
			_, _ = c.Write([]byte(<-replies + "\n"))
			c.Close()
		}
	}()
	entry := func(id string) string {
		return fmt.Sprintf(`{"id":%q,"status":"pending","version":1,"approval_window":{"open":false},"review_url":"%s/p/%s"}`, id, mcpReviewOrigin, id)
	}
	replies <- `{"proposals":[` + entry(a) + `,{"error":"not_found"}]}`
	got := callMCPAction(t.Context(), dir, mcpActionStatus, "fixture", mcpStatusBatch(nil, mcpStatusEntry(a, 1), approval.Object{"proposal_id": b}))
	if frame := <-frames; frame != fmt.Sprintf(`{"op":"action-status","proposals":[{"after":1,"id":%q},{"after":0,"id":%q}],"timeout":40}`, a, b) {
		t.Fatalf("wrong socket request: %s", frame)
	}
	wantEntries := []approval.Object{{"proposal_id": a, "status": "pending", "version": int64(1), "approval_window": approval.Object{"open": false},
		"review_url": mcpReviewOrigin + "/p/" + a}, rulesToolError("not_found", "Beacon's local review service refused the action request.")}
	if !reflect.DeepEqual(got, approval.Object{"proposals": wantEntries}) {
		t.Fatalf("got %v", got)
	}
	unconfirmed := mcpActionUnconfirmed(mcpActionStatus)
	for reply, want := range map[string]approval.Object{
		`{"proposals":[` + entry(a) + `]}`:                                    unconfirmed,
		`{"proposals":[` + entry(a) + `,{"error":"not_found"}],"extra":true}`: unconfirmed,
		`{"proposals":{}}`: unconfirmed,
		`{"proposals":[` + entry(b) + `,` + entry(a) + `]}`: {"proposals": []approval.Object{unconfirmed, unconfirmed}},
	} {
		replies <- reply
		got := callMCPAction(t.Context(), dir, mcpActionStatus, "fixture", mcpStatusBatch(int64(0), mcpStatusEntry(a, 1), mcpStatusEntry(b, 0)))
		<-frames
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("accepted %s: %v", reply, got)
		}
	}
}
