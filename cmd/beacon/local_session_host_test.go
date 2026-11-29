package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/vault"
)

const (
	hostReader        = "act_01m6a6ft00e40r2081040g2081"
	hostPerson        = "act_01m6a6ft00e40r2081040g2082"
	hostCollector     = "act_01m6a6ft00e40r2081040g2083"
	hostApp           = "act_01m6a6ft00e40r2081040g2084"
	hostThread        = "thr_01m6a6ft00e40r2081040g2085"
	hostAsk           = "evt_01m6a6ft00e40r2081040g2086"
	hostLabel         = "Selected review"
	hostSubject       = "github:pr:fixture/work#9"
	hostKey           = "sig_01m6a6ft00e40r2081040g2087_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	hostPrivate       = "untrusted-fixture-text"
	hostList          = `{"jsonrpc":"2.0","id":"list","method":"tools/list"}` + "\n"
	hostIdentityReads = 3
)

// Use only the fixture trust root in the subprocess, including on Darwin where SSL_CERT_FILE does
// not replace platform verification. This is test-only; production uses the normal TLS verifier.
func localHostFixtureRoots() {
	if path := os.Getenv("BEACON_TEST_HOST_CA"); path != "" {
		b, err := os.ReadFile(path)
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(b) {
			panic("invalid local fixture certificate")
		}
		x509.SetFallbackRoots(pool)
	}
}

func runLocalHost(t *testing.T, path, ca, input string, flags ...string) (stdout, stderr string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := localHostCommand(ctx, t, path, ca)
	cmd.Args = append(cmd.Args, flags...)
	cmd.Stdin = strings.NewReader(pilotInitialize + input)
	var diagnostic bytes.Buffer
	cmd.Stderr = &diagnostic
	out, err := cmd.Output()
	return string(out), diagnostic.String(), err
}

func localHostCommand(ctx context.Context, t *testing.T, path, ca string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(ctx, os.Args[0], "local-session-host", "--binding", path)
	cmd.Env = []string{"HOME=" + t.TempDir(), "GORACE=atexit_sleep_ms=0", "GODEBUG=x509usefallbackroots=1", "BEACON_TEST_HOST_CA=" + ca}
	return cmd
}

func hostSession(t *testing.T, path, ca, input string, flags ...string) map[string]approval.Object {
	t.Helper()
	out, stderr, err := runLocalHost(t, path, ca, input, flags...)
	if err != nil || stderr != "" {
		t.Fatalf("host failed: %v; stderr: %s", err, stderr)
	}
	if strings.Contains(out, hostPrivate) || strings.Contains(out, hostKey) {
		t.Fatal("host released raw Signal text or a key")
	}
	return pilotReplies(t, out)
}

func newHostState(t *testing.T) (dir, journalID string) {
	t.Helper()
	dir = previewTemp(t)
	review, err := approval.ParseOrigin(approval.LocalOrigin, "")
	must(t, err)
	must(t, localstate.Save(dir, review))
	j, err := approval.OpenJournal(dir, time.Now(), "")
	must(t, err)
	journalID = j.ID()
	must(t, j.Close())
	must(t, vault.Create(dir))
	return dir, journalID
}

func hostState(t *testing.T, origin string) string {
	t.Helper()
	dir, journalID := newHostState(t)
	commitHostState(t, dir, journalID, origin)
	return dir
}

func commitHostState(t *testing.T, dir, journalID, origin string) {
	t.Helper()
	lock, err := approval.LockOffline(dir)
	must(t, err)
	defer lock.Close()
	u, err := vault.BeginSignalPair(lock)
	must(t, err)
	defer u.Close()
	base := u.Base()
	p := localstate.SignalPreparation{
		Version: 1, Origin: origin, Person: hostPerson, Handle: "fixture", ApprovalActor: hostApp, CollectorActor: hostCollector,
		Journal: journalID, LocalBase: strings.Repeat("0", 64), VaultBase: hex.EncodeToString(base[:]),
	}
	appKey, collectorKey := strings.ReplaceAll(hostKey, "A", "B"), strings.ReplaceAll(hostKey, "A", "C")
	_, err = u.Commit(t.Context(), p.Pair(), []byte(appKey), []byte(collectorKey), vault.SignalPairCommit{
		Prepare: func(bool) error { return localstate.PrepareSignal(lock, p, nil, nil) },
		Check:   func() error { return p.CheckInstance(dir) },
	})
	must(t, err)
}

func hostSocket(t *testing.T, dir string) *approval.Journal {
	t.Helper()
	j := openHostJournal(t, dir)
	listenHostSocket(t, dir, j)
	return j
}

func openHostJournal(t *testing.T, dir string) *approval.Journal {
	t.Helper()
	j, err := approval.OpenJournal(dir, time.Now(), "")
	must(t, err)
	t.Cleanup(func() { must(t, j.Close()) })
	return j
}

func listenHostSocket(t *testing.T, dir string, j *approval.Journal) func() {
	t.Helper()
	o, err := approval.ParseOrigin(approval.LocalOrigin, "")
	must(t, err)
	s, err := actsocket.Listen(dir, j, actsocket.Options{Origin: o, Enabled: []approval.Action{approval.Run}})
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- s.Serve(t.Context()) }()
	stop := sync.OnceFunc(func() {
		must(t, s.Close())
		must(t, <-done)
	})
	t.Cleanup(stop)
	return stop
}

func hostPins(dir, origin string) approval.Object {
	return approval.Object{
		"format": 1, "state_dir": dir, "session": "fixture-host", "checkout": "fixture-work", "model": "fake/model",
		"read_scope": approval.Object{
			"origin": origin, "reader_id": hostReader, "person_id": hostPerson, "handle": "fixture", "collector_id": hostCollector,
			"threads": []approval.Object{{"id": hostThread, "number": 42, "subject": hostSubject, "label": hostLabel, "source": "code"}},
			"sources": approval.Object{"code": "no_channel_reach"},
		},
	}
}

func writeHostPins(t *testing.T, path string, pins approval.Object) {
	t.Helper()
	b, err := json.MarshalIndent(pins, "", "  ")
	must(t, err)
	must(t, approval.WritePrivate(path, b))
}

type hostExchange struct {
	path, post  string
	status      int
	body        approval.Object
	beforeReply func() error
}

func hostIdentityScript() []hostExchange {
	actor := approval.Object{"id": hostReader, "type": "agent", "works_for": hostPerson, "approval_app": false}
	human := approval.Object{"id": hostPerson, "type": "human", "handle": "fixture", "deactivated_at": nil}
	collector := approval.Object{"id": hostCollector, "type": "integration", "works_for": hostPerson, "deactivated_at": nil, "approval_app": false}
	return []hostExchange{
		{path: "/api/me", body: approval.Object{"actor": actor, "curator": false, "scopes": []string{"read"}}},
		{path: "/api/actors/" + hostPerson, body: human},
		{path: "/api/actors/" + hostCollector, body: collector},
	}
}

func hostReadScript() []hostExchange {
	identity := hostIdentityScript()
	human := identity[1].body
	thread := approval.Object{"id": hostThread, "number": 42, "subject": "signal:thread:42", "subjects": []string{"signal:thread:42", hostSubject},
		"subject_count": 2, "last_activity_at": "2025-01-06T09:00:00Z", "archived_at": nil, "merged_into": nil, "title": hostPrivate}
	threadRead := hostExchange{path: "/api/threads?" + url.Values{"subject": {hostSubject}, "text": {"false"}}.Encode(), body: thread}
	queue := url.Values{"person": {hostPerson}, "subject": {hostSubject}, "status": {"open"}, "ball": {"me"}, "text": {"false"}, "limit": {"100"}}
	work := []hostExchange{
		{path: "/api/state?subject=beacon%3Acoverage%3Afixture%3Acode", status: http.StatusNotFound},
		threadRead,
		{path: "/api/queue?" + queue.Encode(), body: approval.Object{"person": human, "data": []any{}, "total": 0, "next_cursor": nil}},
		{path: "/api/search", post: `{"count":true,"group":"event","limit":100,"query":{"children":[{"field":"thread.number","operator":"in","value":["42"]},{"field":"ask.open","operator":"eq","value":true},{"field":"ask.to","operator":"eq","value":"` + hostPerson + `"}],"operator":"and"},"text":false}`,
			body: approval.Object{"data": []any{approval.Object{"thread": thread, "event": approval.Object{
				"id": hostAsk, "occurred_at": "2025-01-05T15:04:00Z", "title": hostPrivate, "body": hostKey,
			}}}, "total": 1, "total_capped": false, "warnings": []any{}, "next_cursor": nil}},
		threadRead,
	}
	return slices.Concat(identity, work, hostIdentityScript())
}

func hostTLS(t *testing.T, script []hostExchange) (origin, ca string, calls func() int64) {
	t.Helper()
	var n atomic.Int64
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := n.Add(1) - 1
		if i >= int64(len(script)) {
			t.Error("unexpected extra Signal request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		step := script[i]
		method := http.MethodGet
		if step.post != "" {
			method = http.MethodPost
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != method || r.URL.RequestURI() != step.path || string(body) != step.post || r.Header.Get("Authorization") != "Bearer "+hostKey {
			t.Errorf("Signal request %d was not the pinned read with the dedicated key", i+1)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if step.beforeReply != nil {
			if err := step.beforeReply(); err != nil {
				t.Errorf("fixture could not interrupt read: %v", err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if step.status != 0 {
			w.WriteHeader(step.status)
		}
		if step.body == nil {
			_, _ = io.WriteString(w, hostPrivate+hostKey)
		} else {
			_ = json.NewEncoder(w).Encode(step.body)
		}
	}))
	t.Cleanup(s.Close)
	ca = filepath.Join(t.TempDir(), "root.pem")
	must(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o600))
	return s.URL, ca, n.Load
}

func expectHostCatalog(t *testing.T, replies map[string]approval.Object, names ...string) {
	t.Helper()
	toolList := replies["list"]["result"].(approval.Object)["tools"].([]any)
	var got []string
	for _, v := range toolList {
		tool := v.(approval.Object)
		name := tool["name"].(string)
		got = append(got, name)
		if name == "what_needs_me" {
			schema, err := json.Marshal(tool["inputSchema"])
			must(t, err)
			if string(schema) != `{"additionalProperties":false,"properties":{},"type":"object"}` {
				t.Fatal("read exposed an argument")
			}
		}
	}
	if !slices.Equal(got, names) {
		t.Fatalf("tool catalog %v, want %v", got, names)
	}
}

func expectHostEgress(t *testing.T, path, address string) {
	t.Helper()
	a, out, stderr := previewCLI()
	if code := a.main(t.Context(), []string{"egress", "--host-binding", path}); code != 0 || stderr.Len() != 0 ||
		!strings.HasPrefix(out.String(), address+" ") ||
		!strings.Contains(out.String(), "Signal attention:") || strings.Count(out.String(), "\n") != 1 {
		t.Fatalf("host egress: exit %d, stdout %q, stderr %q", code, out, stderr)
	}
}

func expectHostWork(t *testing.T, reply approval.Object) {
	t.Helper()
	snapshot, err := approval.ParseObject([]byte(pilotText(t, reply, false)))
	must(t, err)
	readAt, _ := snapshot["read_at"].(string)
	_, err = time.Parse(time.RFC3339Nano, readAt)
	must(t, err)
	delete(snapshot, "read_at")
	b, err := json.Marshal(snapshot)
	must(t, err)
	if string(b) != `{"complete":false,"coverage":[{"source":"code","status":"missing"}],"items":[{"evidence":[{"at":"2025-01-05T15:04:00Z","event_id":"`+hostAsk+`","kind":"open_ask"}],"label":"Selected review","thread_id":"`+hostThread+`","thread_number":42}],"signal_complete":true}` {
		t.Fatal("read did not preserve exactly the partial projection", snapshot)
	}
}

func TestLocalSessionHostStdio(t *testing.T) {
	ok := hostReadScript()
	badActor := hostReadScript()[0]
	badActor.body["scopes"] = []string{"read", "write"}
	badCoverage := slices.Clone(ok[:4])
	badCoverage[3].status = http.StatusForbidden
	badFinal := slices.Clone(ok[:len(ok)-hostIdentityReads])
	badFinal[len(badFinal)-1] = hostExchange{path: ok[4].path, status: http.StatusUnauthorized}
	script := slices.Concat(ok, []hostExchange{badActor}, badCoverage, badFinal)
	origin, ca, calls := hostTLS(t, slices.Concat(script, ok))
	dir := hostState(t, origin)
	j := hostSocket(t, dir)
	path := filepath.Join(previewTemp(t), "binding.json")
	writeHostPins(t, path, hostPins(dir, origin))
	read := pilotCall(t, "read", "what_needs_me", approval.Object{})
	get := pilotCall(t, "get", "get_run_receipt", approval.Object{})
	send := pilotCall(t, "send", "propose_agent_run", approval.Object{"prompt": pilotPrompt, "reason": pilotReason})
	defaultPilot := runPilot(t, dir, previewTemp(t), "fixture-host", pilotInitialize+hostList+read)
	expectHostCatalog(t, defaultPilot, "propose_agent_run", "get_run_receipt")
	if pilotText(t, defaultPilot["read"], true) != "unknown_tool" || calls() != 0 {
		t.Fatal("default pilot enabled a read")
	}

	// Listing egress and reading without an exact reader slot must not contact Signal. The paired
	// collector and app exist, as do other reader slots with the wrong person, reader or origin.
	for _, b := range []vault.Binding{
		vault.SignalAttentionBinding(origin, hostApp, hostReader),
		vault.SignalAttentionBinding(origin, hostPerson, hostApp),
		vault.SignalAttentionBinding("https://127.0.0.1:1", hostPerson, hostReader),
	} {
		must(t, vault.Put(dir, b, strings.ReplaceAll(hostKey, "A", "D")))
	}
	expectHostEgress(t, path, strings.TrimPrefix(origin, "https://"))
	o := hostSession(t, path, ca, hostList+read+get)
	expectHostCatalog(t, o, "propose_agent_run", "get_run_receipt", "what_needs_me")
	if pilotText(t, o["read"], true) != "attention_unavailable" || calls() != 0 {
		t.Fatal("missing reader slot did not fail closed")
	}
	expectPilotReceipt(t, o["get"], approval.Object{"submission": "not_submitted"})
	must(t, vault.Put(dir, vault.SignalAttentionBinding(origin, hostPerson, hostReader), hostKey))

	// Arguments cannot choose scope; even model and reader claims in metadata cannot override it.
	spoof := pilotCall(t, "spoof", "what_needs_me", approval.Object{"person_id": hostApp, "origin": "https://127.0.0.1:1", "model": "other/model"})
	meta := `{"jsonrpc":"2.0","id":"read","method":"tools/call","params":{"name":"what_needs_me","_meta":{"reader_id":"` + hostApp + `","origin":"https://127.0.0.1:1","model":"other/model"}}}` + "\n"
	o = hostSession(t, path, ca, spoof+meta+send+get)
	if pilotText(t, o["spoof"], true) != "invalid_arguments" || calls() != int64(len(ok)) {
		t.Fatal("read was not limited to the host's one authorized selection")
	}
	expectHostWork(t, o["read"])
	pending, err := j.Pending(time.Now())
	must(t, err)
	if len(pending) != 1 || pending[0].Params["prompt"] != pilotPrompt || pending[0].Reason != pilotReason ||
		pending[0].Params["checkout"] != "fixture-work" || pending[0].Params["model"] != "fake/model" || pending[0].Session != "fixture-host" {
		t.Fatal("expected one pending draft, with the exact model input and trusted pins")
	}
	id := pending[0].ID
	want := approval.Object{"proposal_id": id, "review_url": approval.LocalOrigin + "/p/" + id, "submission": "recorded", "status": "pending", "version": 1}
	expectPilotReceipt(t, o["send"], want)
	expectPilotReceipt(t, o["get"], want)

	// Restart retains the link and the consumed slot. Each read reauthorizes, even after a good
	// read or work evidence already obtained: 403 on coverage and 401 on the final thread check deny all.
	o = hostSession(t, path, ca, get+send+read+strings.Replace(read, `"id":"read"`, `"id":"coverage"`, 1)+strings.Replace(read, `"id":"read"`, `"id":"final"`, 1))
	expectPilotReceipt(t, o["get"], want)
	for _, id := range []string{"read", "coverage", "final"} {
		if pilotText(t, o[id], true) != "attention_unavailable" {
			t.Fatal("authorization failure leaked attention results")
		}
	}
	if calls() != int64(len(script)) || !strings.HasPrefix(pilotText(t, o["send"], true), "submission_already_attempted") {
		t.Fatal("restart skipped authorization or reopened the slot")
	}

	receipt := hostReceiptFile(t, path)
	for _, field := range []string{"session", "model", "label", "reader_id"} {
		t.Run("changed_"+field, func(t *testing.T) {
			pins := hostPins(dir, origin)
			scope := pins["read_scope"].(approval.Object)
			switch field {
			case "session":
				pins[field] = "another-host"
			case "model":
				pins[field] = "other/model"
			case "label":
				scope["threads"].([]approval.Object)[0][field] = "another selected label"
			case "reader_id":
				scope[field] = "act_01m6a6ft00e40r2081040g208d"
			}
			writeHostPins(t, path, pins)
			out, stderr, err := runLocalHost(t, path, ca, get+send)
			if out != "" || err == nil || !strings.Contains(stderr, "receipt does not match the host binding") {
				t.Fatal("changed pins opened or exposed the same slot")
			}
		})
	}
	after := hostReceiptFile(t, path)
	if !bytes.Equal(receipt, after) {
		t.Fatal("rebind changed the durable receipt")
	}
	pending, err = j.Pending(time.Now())
	must(t, err)
	if len(pending) != 1 || pending[0].ID != id || calls() != int64(len(script)) {
		t.Fatal("host should have made only one proposal and the scripted reads")
	}

	// The read-only CLI uses the same pinned projection without a model argument.
	// Even with a live proposal socket and a known receipt, neither is exposed to this client.
	writeHostPins(t, path, hostPins(dir, origin))
	o = hostSession(t, path, ca, hostList+send+get+spoof+meta, "--read-only")
	expectHostCatalog(t, o, "what_needs_me")
	if pilotText(t, o["send"], true) != "unknown_tool" || pilotText(t, o["get"], true) != "unknown_tool" ||
		pilotText(t, o["spoof"], true) != "invalid_arguments" || calls() != int64(len(script)+len(ok)) ||
		!bytes.Equal(receipt, hostReceiptFile(t, path)) {
		t.Fatal("read-only host changed the selected read or released or modified a receipt")
	}
	expectHostWork(t, o["read"])

	// The prior host format matched the disk journal, but never confirmed the live socket.
	// Even a valid-looking legacy handoff must not expose metadata or reset the attempt.
	old, err := approval.ParseObject(receipt)
	must(t, err)
	if old["journal_id"] != j.ID() || old["format"] != int64(3) {
		t.Fatal("new receipt did not bind the live journal")
	}
	old["format"] = 2
	delete(old, "journal_id")
	legacy, err := json.Marshal(old)
	must(t, err)
	must(t, approval.WritePrivate(hostSlotPath(path), legacy))
	o = hostSession(t, path, ca, get+send)
	expectPilotReceipt(t, o["get"], approval.Object{"submission": "unknown"})
	if !strings.HasPrefix(pilotText(t, o["send"], true), "submission_already_attempted") || !bytes.Equal(legacy, hostReceiptFile(t, path)) {
		t.Fatal("legacy handoff was reused or the slot was reopened")
	}
}

func TestLocalSessionHostReadOnlyRefusesMultipleThreads(t *testing.T) {
	const origin = "https://unused.fixture.test"
	path := filepath.Join(previewTemp(t), "binding.json")
	pins := hostPins(hostState(t, origin), origin)
	scope := pins["read_scope"].(approval.Object)
	threads := scope["threads"].([]approval.Object)
	second := maps.Clone(threads[0])
	second["id"], second["number"], second["subject"] = "thr_01m6a6ft00e40r2081040g2089", 43, "github:pr:fixture/work#10"
	scope["threads"] = append(threads, second)
	writeHostPins(t, path, pins)
	// The binding is valid for the combined host, but must not start in read-only mode.
	expectHostEgress(t, path, "unused.fixture.test:443")
	out, stderr, err := runLocalHost(t, path, "", hostList, "--read-only")
	if err == nil || out != "" || !strings.Contains(stderr, "exactly one Signal thread") {
		t.Fatal("read-only host accepted a binding with more than one thread")
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(path), "local-session-host.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only host opened the slot for a refused binding")
	}
}

func TestLocalSessionHostWaitsForSignalCommit(t *testing.T) {
	dir, _ := newHostState(t)
	home := t.TempDir()
	config := filepath.Join(home, "config")
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv("BEACON_CONFIG", "")
	// A reader key and a fully synced candidate do not activate the preparation. Stop the
	// fixture process before the rename, leaving the candidate but not publishing it.
	must(t, vault.Put(dir, vault.SignalAttentionBinding(checkOrigin, checkPerson, checkOther), hostKey))
	beforeDB := readSignalFixture(t, dir, signalDB)
	must(t, approval.WritePrivate(filepath.Join(dir, signalApplyMarker), nil))
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSignalApplyInterruptedChild$")
	cmd.Env = []string{"HOME=" + home, "XDG_CONFIG_HOME=" + config, "GORACE=atexit_sleep_ms=0",
		"BEACON_APPLY_FIXTURE_DIR=" + dir, "BEACON_APPLY_FIXTURE_STEP=" + signalVaultReady}
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 47 || len(output) != 0 || !bytes.Equal(beforeDB, readSignalFixture(t, dir, signalDB)) {
		t.Fatal("fixture did not stop just before vault publication")
	}
	path := filepath.Join(previewTemp(t), "binding.json")
	pins := hostPins(dir, checkOrigin)
	scope := pins["read_scope"].(approval.Object)
	scope["person_id"], scope["reader_id"], scope["collector_id"] = checkPerson, checkOther, checkRelay
	writeHostPins(t, path, pins)
	get := pilotCall(t, "get", "get_run_receipt", approval.Object{})
	send := pilotCall(t, "send", "propose_agent_run", approval.Object{"prompt": pilotPrompt, "reason": pilotReason})
	before := fixtureTree(t, dir)
	bindingBefore := fixtureTree(t, filepath.Dir(path))
	stdout, stderr, err := runLocalHost(t, path, "", get+send)
	if err == nil || stdout != "" || stderr != "beacon: local session needs an active, unambiguous paired Signal connection\n" {
		t.Fatal("the uncommitted preparation admitted the host")
	}
	// Egress still describes the nonsecret configuration without an accessible vault key.
	keyPath := filepath.Join(dir, "unattended.keyx")
	must(t, os.Rename(keyPath, keyPath+".held"))
	expectHostEgress(t, path, "signal.fixture.test:443")
	pilot := runPilot(t, dir, previewTemp(t), "fixture-host", pilotInitialize+hostList+get)
	expectHostCatalog(t, pilot, "propose_agent_run", "get_run_receipt")
	expectPilotReceipt(t, pilot["get"], approval.Object{"submission": "not_submitted"})
	must(t, os.Rename(keyPath+".held", keyPath))
	if !maps.Equal(before, fixtureTree(t, dir)) || !maps.Equal(bindingBefore, fixtureTree(t, filepath.Dir(path))) {
		t.Fatal("an inspection or refused launch changed state or opened the host slot")
	}

	f := signalVerificationFixture(t)
	if code, out, _ := runSignalApply(t.Context(), t, f, applyArgs(dir, checkPerson), applyInput(t), nil); code != 0 ||
		!strings.Contains(out, "Both keys were saved together") || len(f.calls) != 6 {
		t.Fatal("retry did not reverify and activate the preparation")
	}
	j := hostSocket(t, dir) // only the fixture socket; no review listener or dispatch
	o := hostSession(t, path, "", hostList+get+send)
	expectHostCatalog(t, o, "propose_agent_run", "get_run_receipt", "what_needs_me")
	expectPilotReceipt(t, o["get"], approval.Object{"submission": "not_submitted"})
	pending, err := j.Pending(time.Now())
	must(t, err)
	if len(pending) != 1 {
		t.Fatal("successful retry did not admit the first proposal")
	}
	id := pending[0].ID
	expectPilotReceipt(t, o["send"], approval.Object{"submission": "recorded", "proposal_id": id,
		"review_url": approval.LocalOrigin + "/p/" + id, "status": "pending", "version": 1})
}

func TestLocalSessionHostRechecksSignalCommit(t *testing.T) {
	dir, journalID := newHostState(t)
	dbPath := filepath.Join(dir, signalDB)
	script := hostReadScript()
	script[len(script)-1].beforeReply = func() error { return os.Remove(dbPath) }
	origin, ca, calls := hostTLS(t, script)
	commitHostState(t, dir, journalID, origin)
	must(t, vault.Put(dir, vault.SignalAttentionBinding(origin, hostPerson, hostReader), hostKey))
	activeDB := readSignalFixture(t, dir, signalDB)
	j := hostSocket(t, dir)
	path := filepath.Join(previewTemp(t), "binding.json")
	writeHostPins(t, path, hostPins(dir, origin))

	// Keep one stdio connection open while its vault changes. Wait for each reply before the
	// next call or edit, except for the scripted loss on the last Signal read of the first call.
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := localHostCommand(ctx, t, path, ca)
	in, err := cmd.StdinPipe()
	must(t, err)
	out, err := cmd.StdoutPipe()
	must(t, err)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	must(t, cmd.Start())
	defer func() {
		_ = in.Close()
		if err := cmd.Wait(); err != nil || stderr.Len() != 0 {
			t.Errorf("open host session did not finish cleanly: %v; stderr: %s", err, &stderr)
		}
	}()
	r := bufio.NewReader(out)
	exchange := func(id, frame string) approval.Object {
		t.Helper()
		_, err := io.WriteString(in, frame)
		must(t, err)
		line, err := r.ReadString('\n')
		must(t, err)
		return pilotReplies(t, line)[id]
	}
	if exchange("init", pilotInitialize)["result"] == nil {
		t.Fatal("could not open an active host session")
	}
	read := pilotCall(t, "read", "what_needs_me", approval.Object{})
	get := pilotCall(t, "get", "get_run_receipt", approval.Object{})
	send := pilotCall(t, "send", "propose_agent_run", approval.Object{"prompt": pilotPrompt, "reason": pilotReason})
	const unavailable = "host_binding_unavailable"
	if pilotText(t, exchange("read", read), true) != unavailable || calls() != int64(len(script)) {
		t.Fatal("loss during a read did not suppress otherwise valid work")
	}
	assertUnavailable := func() {
		t.Helper()
		for id, call := range map[string]string{"read": read, "get": get, "send": send} {
			if pilotText(t, exchange(id, call), true) != unavailable {
				t.Fatalf("%s was not refused without work or receipt", id)
			}
		}
		if calls() != int64(len(script)) {
			t.Fatal("a denied call contacted Signal")
		}
	}
	assertUnavailable()
	if _, err := os.Lstat(filepath.Join(filepath.Dir(path), "local-session-host.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a denied call consumed the draft slot")
	}
	pending, err := j.Pending(time.Now())
	must(t, err)
	if len(pending) != 0 {
		t.Fatal("a denied call submitted a draft")
	}

	must(t, approval.WritePrivate(dbPath, activeDB))
	sent := exchange("send", send)
	pending, err = j.Pending(time.Now())
	must(t, err)
	if len(pending) != 1 {
		t.Fatal("the restored pair did not permit the first proposal")
	}
	id := pending[0].ID
	want := approval.Object{"submission": "recorded", "proposal_id": id, "review_url": approval.LocalOrigin + "/p/" + id,
		"status": "pending", "version": 1}
	expectPilotReceipt(t, sent, want)
	receipt := hostReceiptFile(t, path)
	// Both original slots and the reader are still present, but a competing record slot makes
	// activation ambiguous. In particular get_run_receipt must not expose the stored handoff.
	must(t, vault.Put(dir, vault.SignalRecordBinding("https://other.fixture.test", hostApp), "synthetic-competing-slot"))
	assertUnavailable()
	if !bytes.Equal(receipt, hostReceiptFile(t, path)) {
		t.Fatal("activation refusal changed the occupied slot")
	}
	must(t, approval.WritePrivate(dbPath, activeDB))
	expectPilotReceipt(t, exchange("get", get), want)
	if !strings.HasPrefix(pilotText(t, exchange("send", send), true), "submission_already_attempted") {
		t.Fatal("restoring activation reopened the occupied slot")
	}
	pending, err = j.Pending(time.Now())
	must(t, err)
	if len(pending) != 1 || pending[0].ID != id {
		t.Fatal("activation loss or restoration resent the original draft")
	}
}

func TestLocalSessionHostRechecksDedicatedReader(t *testing.T) {
	for _, change := range []string{"removed", "rotated", "aliased"} {
		t.Run(change, func(t *testing.T) {
			dir, journalID := newHostState(t)
			script := hostReadScript()
			edit := make(chan func() error, 1)
			script[len(script)-1].beforeReply = func() error { return (<-edit)() }
			origin, ca, calls := hostTLS(t, script)
			commitHostState(t, dir, journalID, origin)
			db := readSignalFixture(t, dir, signalDB) // active pair, no reader yet
			reader := vault.SignalAttentionBinding(origin, hostPerson, hostReader)
			must(t, vault.Put(dir, reader, hostKey))
			switch change {
			case "removed":
				edit <- func() error { return approval.WritePrivate(filepath.Join(dir, signalDB), db) }
			case "rotated":
				edit <- func() error { return vault.Put(dir, reader, strings.ReplaceAll(hostKey, "A", "D")) }
			case "aliased":
				alias := vault.SignalAttentionBinding(origin, hostPerson, hostApp)
				edit <- func() error { return vault.Put(dir, alias, hostKey) }
			}
			path := filepath.Join(previewTemp(t), "binding.json")
			writeHostPins(t, path, hostPins(dir, origin))
			read := pilotCall(t, "read", "what_needs_me", approval.Object{})
			get := pilotCall(t, "get", "get_run_receipt", approval.Object{})
			o := hostSession(t, path, ca, read+get)
			if pilotText(t, o["read"], true) != "attention_unavailable" || calls() != int64(len(script)) {
				t.Fatal("a change to the dedicated slot released work or retried the read")
			}
			expectPilotReceipt(t, o["get"], approval.Object{"submission": "not_submitted"})
		})
	}
}

func hostSlotPath(binding string) string {
	return filepath.Join(filepath.Dir(binding), "local-session-host.json")
}

func hostReceiptFile(t *testing.T, binding string) []byte {
	t.Helper()
	path := hostSlotPath(binding)
	_, err := approval.CheckPrivate(path, 0o600)
	must(t, err)
	b, err := os.ReadFile(path)
	must(t, err)
	return b
}

func TestLocalSessionHostRejectsAmbiguousBinding(t *testing.T) {
	const origin = "https://127.0.0.1:1" // rejected before vault, socket, or network access
	dir := hostState(t, origin)
	parent := previewTemp(t)
	path := filepath.Join(parent, "binding.json")
	assertDenied := func(t *testing.T, path string) {
		t.Helper()
		a, out, stderr := previewCLI()
		if code := a.main(t.Context(), []string{"egress", "--host-binding", path}); code == 0 || out.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("egress admitted invalid binding (exit %d)", code)
		}
		stdout, stderrText, err := runLocalHost(t, path, "", hostList)
		if err == nil || stdout != "" || stderrText == "" || strings.Contains(stderrText, hostKey) {
			t.Fatal("invalid binding reached MCP or disclosed credentials")
		}
		if _, err := os.Lstat(filepath.Join(parent, "local-session-host.lock")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid binding opened a slot")
		}
	}
	for _, tc := range []struct{ field, value string }{
		{"origin", "https://127.0.0.1:2"}, {"person_id", hostApp}, {"handle", "other"},
		{"collector_id", hostApp}, {"reader_id", hostApp},
		{"Origin", origin}, {"credential", hostKey},
	} {
		t.Run(tc.field, func(t *testing.T) {
			pins := hostPins(dir, origin)
			pins["read_scope"].(approval.Object)[tc.field] = tc.value
			writeHostPins(t, path, pins)
			assertDenied(t, path)
		})
	}
	for _, name := range []string{"duplicate_thread", "unused_source", "duplicate_key", "public_file", "symlink", "legacy_collector", "legacy_delivery", "wrong_review_origin"} {
		t.Run(name, func(t *testing.T) {
			pins := hostPins(dir, origin)
			scope := pins["read_scope"].(approval.Object)
			if name == "duplicate_thread" {
				scope["threads"] = append(scope["threads"].([]approval.Object), scope["threads"].([]approval.Object)[0])
			} else if name == "unused_source" {
				scope["sources"].(approval.Object)["other"] = "require_channel_reach"
			}
			writeHostPins(t, path, pins)
			candidate := path
			switch name {
			case "duplicate_key":
				b, err := os.ReadFile(path)
				must(t, err)
				must(t, approval.WritePrivate(path, append([]byte(`{"format":1,`), b[1:]...)))
			case "public_file":
				must(t, os.Chmod(path, 0o644))
				t.Cleanup(func() { must(t, os.Chmod(path, 0o600)) })
			case "symlink":
				candidate = filepath.Join(parent, "alias.json")
				must(t, os.Symlink(path, candidate))
			case "legacy_collector":
				legacy := filepath.Join(dir, "config.yaml")
				must(t, approval.WritePrivate(legacy, []byte("sources: []\n")))
				t.Cleanup(func() { must(t, os.Remove(legacy)) })
			case "legacy_delivery":
				legacy := filepath.Join(dir, "action-providers.json")
				b, err := json.Marshal(approval.Object{"signal": approval.Object{
					"origin": origin, "actor_id": hostApp, "person_id": hostPerson, "handle": "fixture",
				}})
				must(t, err)
				must(t, approval.WritePrivate(legacy, b))
				t.Cleanup(func() { must(t, os.Remove(legacy)) })
			case "wrong_review_origin":
				pilotSettings(t, dir)
			}
			assertDenied(t, candidate)
		})
	}
}

func TestLocalSessionHostRejectsAliasedSlotFiles(t *testing.T) {
	const origin = "https://signal.fixture.test"
	dir := hostState(t, origin)
	for _, tc := range []struct{ name, bindingName, alias string }{
		{"binding_lock_hardlink", "binding.json", "local-session-host.lock"},
		{"binding_receipt_hardlink", "binding.json", "local-session-host.json"},
		{"lock_receipt_hardlink", "binding.json", "lock"},
		{"binding_lock_case_alias", "LOCAL-SESSION-HOST.LOCK", "local-session-host.lock"},
		{"binding_receipt_case_alias", "LOCAL-SESSION-HOST.JSON", "local-session-host.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := previewTemp(t)
			path, alias := filepath.Join(parent, tc.bindingName), filepath.Join(parent, tc.alias)
			writeHostPins(t, path, hostPins(dir, origin))
			switch {
			case tc.alias == "lock":
				lock := filepath.Join(parent, "local-session-host.lock")
				must(t, approval.WritePrivate(lock, nil))
				must(t, os.Link(lock, hostSlotPath(path)))
			case strings.HasSuffix(tc.name, "hardlink"):
				must(t, os.Link(path, alias))
			default:
				if _, err := os.Lstat(alias); errors.Is(err, os.ErrNotExist) {
					t.Skip("fixture filesystem distinguishes these spellings")
				} else {
					must(t, err)
				}
			}
			before := fixtureTree(t, parent)
			a, out, _ := previewCLI()
			if code := a.main(t.Context(), []string{"egress", "--host-binding", path}); code == 0 || out.Len() != 0 {
				t.Fatal("egress admitted an aliased binding or slot")
			}
			stdout, _, err := runLocalHost(t, path, "", hostList)
			if err == nil || stdout != "" || !maps.Equal(before, fixtureTree(t, parent)) {
				t.Fatal("host admitted an aliased file or modified its directory")
			}
		})
	}
}

func TestLocalSessionHostWrongLiveJournal(t *testing.T) {
	const origin = "https://signal.fixture.test"
	dir := hostState(t, origin)
	intended := openHostJournal(t, dir)
	other := openHostJournal(t, previewTemp(t))
	stop := listenHostSocket(t, dir, intended)
	path := filepath.Join(previewTemp(t), "binding.json")
	writeHostPins(t, path, hostPins(dir, origin))
	send := pilotCall(t, "send", "propose_agent_run", approval.Object{"prompt": pilotPrompt, "reason": pilotReason})
	get := pilotCall(t, "get", "get_run_receipt", approval.Object{})
	o := hostSession(t, path, "", send)
	pending, err := intended.Pending(time.Now())
	must(t, err)
	if len(pending) != 1 {
		t.Fatal("expected one draft on the intended journal")
	}
	id := pending[0].ID
	expectPilotReceipt(t, o["send"], approval.Object{"submission": "recorded", "proposal_id": id,
		"review_url": approval.LocalOrigin + "/p/" + id, "status": "pending", "version": 1})
	stop()
	listenHostSocket(t, dir, other) // same path, user and review origin, different open journal
	o = hostSession(t, path, "", get)
	expectPilotReceipt(t, o["get"], approval.Object{"submission": "recorded", "proposal_id": id, "readback": "unavailable"})

	// An independent session at the same paired state must not submit its first draft here.
	path = filepath.Join(previewTemp(t), "binding.json")
	pins := hostPins(dir, origin)
	pins["session"] = "second-fixture-host"
	writeHostPins(t, path, pins)
	o = hostSession(t, path, "", send)
	expectPilotReceipt(t, o["send"], approval.Object{"submission": "unknown"})
	o = hostSession(t, path, "", get+send)
	expectPilotReceipt(t, o["get"], approval.Object{"submission": "unknown"})
	if !strings.HasPrefix(pilotText(t, o["send"], true), "submission_already_attempted") {
		t.Fatal("journal mismatch reopened the slot")
	}
	pending, err = other.Pending(time.Now())
	must(t, err)
	if len(pending) != 0 {
		t.Fatal("the wrong live journal received a draft")
	}
}

func TestLocalSessionHostReauthorizesAfterJournalHandshake(t *testing.T) {
	for _, op := range []string{"propose", "get"} {
		t.Run(op, func(t *testing.T) {
			const origin = "https://signal.fixture.test"
			dir := hostState(t, origin)
			j := openHostJournal(t, dir)
			path := filepath.Join(previewTemp(t), "binding.json")
			writeHostPins(t, path, hostPins(dir, origin))
			send := pilotCall(t, "propose", "propose_agent_run", approval.Object{"prompt": pilotPrompt, "reason": pilotReason})
			get := pilotCall(t, "get", "get_run_receipt", approval.Object{})
			input, wantPending := send, 0
			var before []byte
			if op == "get" {
				// First obtain a real, verified receipt in the fixture journal. The second connection
				// must not send its saved proposal ID after the authorization loss.
				stop := listenHostSocket(t, dir, j)
				o := hostSession(t, path, "", send)
				pending, err := j.Pending(time.Now())
				must(t, err)
				if len(pending) != 1 {
					t.Fatal("fixture did not record a proposal for read-back")
				}
				id := pending[0].ID
				expectPilotReceipt(t, o["propose"], approval.Object{"submission": "recorded", "proposal_id": id,
					"review_url": approval.LocalOrigin + "/p/" + id, "status": "pending", "version": 1})
				before = hostReceiptFile(t, path)
				stop()
				must(t, os.Remove(filepath.Join(dir, "run")))
				input, wantPending = get, 1
			}

			l := pilotListener(t, dir)
			db := filepath.Join(dir, signalDB)
			done := make(chan error, 1)
			go func() {
				done <- serveHostJournal(l, j.ID(), func() error {
					// Revoke only after receiving the bind request, then send a valid journal ACK.
					return os.Rename(db, db+".held")
				}, func(r *bufio.Reader, _ *json.Encoder) error {
					_, err := r.ReadByte()
					if err != io.EOF {
						return errors.New("expected the bound connection to close without any request bytes")
					}
					return nil
				})
			}()
			o := hostSession(t, path, "", input)
			must(t, <-done)
			if pilotText(t, o[op], true) != "host_binding_unavailable" {
				t.Fatal("post-handshake refusal exposed a tool result")
			}
			must(t, l.Close())
			must(t, os.Rename(db+".held", db))
			input = send
			if op == "propose" {
				input = get + send
			} else if !bytes.Equal(before, hostReceiptFile(t, path)) {
				t.Fatal("refused read-back modified the recorded receipt")
			}
			o = hostSession(t, path, "", input)
			if op == "propose" {
				expectPilotReceipt(t, o["get"], approval.Object{"submission": "unknown"})
			}
			if !strings.HasPrefix(pilotText(t, o["propose"], true), "submission_already_attempted") {
				t.Fatal("restoring authorization reopened the consumed slot")
			}
			pending, err := j.Pending(time.Now())
			must(t, err)
			if len(pending) != wantPending {
				t.Fatal("a refused or repeated call changed the journal")
			}
		})
	}
}

func TestLocalSessionHostUncertainAcknowledgement(t *testing.T) {
	for _, outcome := range []string{"lost", "missing_journal", "wrong_journal", "lost_activation"} {
		t.Run(outcome, func(t *testing.T) {
			const origin = "https://signal.fixture.test"
			dir, backend := hostState(t, origin), previewTemp(t)
			j := openHostJournal(t, dir)
			listenHostSocket(t, backend, j)
			path := filepath.Join(previewTemp(t), "binding.json")
			writeHostPins(t, path, hostPins(dir, origin))
			l := pilotListener(t, dir)
			db := filepath.Join(dir, signalDB)
			done := make(chan error, 1)
			go func() {
				done <- serveHostProposal(l, j.ID(), func(request approval.Object) (approval.Object, error) {
					b, err := os.ReadFile(hostSlotPath(path))
					marker, parseErr := approval.ParseObject(b)
					if err != nil || parseErr != nil || len(marker) != 7 || marker["host_digest"] == nil ||
						marker["format"] != int64(3) || marker["journal_id"] != j.ID() {
						return nil, errors.New("draft was sent without the journal-bound pre-send marker")
					}
					recorded, err := actsocket.CallInJournal(t.Context(), backend, j.ID(), request, nil)
					if err != nil || recorded["status"] != "pending" || recorded["review_url"] == nil {
						return nil, errors.New("fixture did not journal the draft")
					}
					switch outcome {
					case "lost":
						return nil, nil // drop the real acknowledgement after the journal commit
					case "missing_journal":
						delete(recorded, "journal_id")
					case "wrong_journal":
						recorded["journal_id"] = "jrn_01m6a6ft00e40r2081040g2080"
					case "lost_activation":
						return recorded, os.Rename(db, db+".held")
					}
					return recorded, nil
				})
			}()
			send := pilotCall(t, "send", "propose_agent_run", approval.Object{"prompt": pilotPrompt, "reason": pilotReason})
			get := pilotCall(t, "get", "get_run_receipt", approval.Object{})
			o := hostSession(t, path, "", send)
			must(t, <-done)
			want := approval.Object{"submission": "unknown"}
			if outcome == "lost_activation" {
				if pilotText(t, o["send"], true) != "host_binding_unavailable" {
					t.Fatal("lost activation released a handoff")
				}
				must(t, os.Rename(db+".held", db))
			} else {
				expectPilotReceipt(t, o["send"], want)
			}
			o = hostSession(t, path, "", get+send)
			expectPilotReceipt(t, o["get"], want)
			if !strings.HasPrefix(pilotText(t, o["send"], true), "submission_already_attempted") {
				t.Fatal("unknown submission could be retried")
			}
			must(t, l.SetDeadline(time.Now().Add(50*time.Millisecond)))
			if c, err := l.AcceptUnix(); err == nil {
				_ = c.Close()
				t.Fatal("restart contacted the socket without a proven proposal ID")
			} else if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
			pending, err := j.Pending(time.Now())
			must(t, err)
			if len(pending) != 1 || pending[0].Params["prompt"] != pilotPrompt {
				t.Fatal("expected exactly one pending draft despite the uncertain acknowledgement")
			}
		})
	}
}

func serveHostProposal(l *net.UnixListener, journal string, respond func(approval.Object) (approval.Object, error)) error {
	return serveHostJournal(l, journal, nil, func(r *bufio.Reader, w *json.Encoder) error {
		request, err := readHostFrame(r)
		if err != nil || request["op"] != "propose" || request["type"] != "agent.run" {
			return errors.New("expected one agent.run proposal on the bound connection")
		}
		reply, err := respond(request)
		if err != nil || reply == nil {
			return err
		}
		return w.Encode(reply)
	})
}

func serveHostJournal(l *net.UnixListener, journal string, beforeReply func() error, next func(*bufio.Reader, *json.Encoder) error) error {
	c, err := l.AcceptUnix()
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	r, w := bufio.NewReaderSize(c, actsocket.FrameMax), json.NewEncoder(c)
	bind, err := readHostFrame(r)
	if err != nil || !maps.Equal(bind, approval.Object{"op": "bind-journal", "journal_id": journal}) {
		return errors.New("expected a journal check, without draft content")
	}
	if beforeReply != nil {
		if err := beforeReply(); err != nil {
			return err
		}
	}
	if err := w.Encode(approval.Object{"journal_id": journal}); err != nil {
		return err
	}
	return next(r, w)
}

func readHostFrame(r *bufio.Reader) (approval.Object, error) {
	b, err := r.ReadSlice('\n')
	if err != nil {
		return nil, err
	}
	return approval.ParseObject(b)
}
