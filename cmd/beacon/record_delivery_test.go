package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

const recordDeliveryServerText = "fixture-server-refusal-text"

// recordSignal is a fake Signal record route. It refuses the first record with
// text of its own, then accepts every record.
func recordSignal(t *testing.T) (*approval.SignalRecords, *atomic.Int32) {
	t.Helper()
	var posts atomic.Int32
	srv := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/app-records" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if posts.Add(1) == 1 {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"error":{"code":"invalid","message":%q,"details":{"field":"/metadata/%s"}}}`, recordDeliveryServerText, recordDeliveryServerText)
			return
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"event_id":"evt_01m6a6ft00e81840g2081040g%d","replayed":false}`, posts.Load())
	}))
	t.Cleanup(srv.Close)
	records, err := approval.NewSignalRecords(srv.URL, egresstest.ApprovalApp)
	must(t, err)
	return records, &posts
}

var recordDeliveryWho = approval.SignalIdentity{Person: checkPerson, Handle: "fixture"}

// blockRecordDelivery queues one proposal record and lets the fake Signal refuse it.
func blockRecordDelivery(t *testing.T, j *approval.Journal, records *approval.SignalRecords, at, stoppedAt time.Time) {
	t.Helper()
	_, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture-private-reason", Params: mcpRunArgs()["params"].(approval.Object)},
		approval.PeerLabel{}, at)
	must(t, err)
	j.SetWindowClock(func() time.Time { return stoppedAt })
	out, err := j.Drain(t.Context(), recordDeliveryWho, records)
	must(t, err)
	if out.Stopped == "" || out.Sent != 0 {
		t.Fatalf("the fake refusal did not stop delivery: %+v", out)
	}
}

func assertNoRefusalText(t *testing.T, where, text string) {
	t.Helper()
	for _, banned := range []string{recordDeliveryServerText, "refused:", "fixture-private-reason", checkPerson} {
		if strings.Contains(text, banned) {
			t.Fatalf("%s disclosed %q: %s", where, banned, text)
		}
	}
}

func TestRecordDeliveryBlockIsReportedAndClears(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any
			Method string
			Params struct{ Name string }
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		switch req.Method {
		case "initialize":
			fmt.Fprint(w, sessionInitReply)
		case "tools/call":
			if req.Params.Name == mcpGetSystemStatus {
				sessionWriteReply(w, req.ID, `{"signal":{"version":"0.2.1","commit":"aabbccddeeff"}}`, false)
				return
			}
			sessionWriteReply(w, req.ID, sessionFixtureReply(req.Params.Name), false)
		default:
			t.Errorf("unexpected method %q", req.Method)
		}
	}, "start_session", "get_system_status")
	dir := mcpTestInstallation(t, s.URL, true)
	j := sessionTestSocket(t, dir, actsocket.Options{})
	records, posts := recordSignal(t)
	stoppedAt := signalSetupTime.Add(-5 * time.Minute).UTC()
	blockRecordDelivery(t, j, records, signalSetupTime.Add(-10*time.Minute), stoppedAt)
	blocked := approval.Object{"blocked": true, "type": "app.action.proposed", "action": "agent.run", "stopped_by": "server",
		"status_class": "4xx", "since": stoppedAt.Format(time.RFC3339)}

	var stdout bytes.Buffer
	a := &app{stdout: &stdout}
	if !a.printApprovalAttention(t.Context(), dir) {
		t.Fatal("status could not read the approval socket")
	}
	if want := "Record delivery: blocked at record type app.action.proposed (agent.run) since " + stoppedAt.Format(time.RFC3339) +
		"; refused with HTTP 4xx\n  Later records wait in order. " + approval.RecordDeliveryGuidance(approval.StoppedByServer) + "\n"; !strings.HasSuffix(stdout.String(), want) {
		t.Fatalf("status:\n%s", &stdout)
	}
	assertNoRefusalText(t, "status", stdout.String())

	c := startMCPTest(t, t.Context(), dir)
	c.send(t, sessionInit)
	c.receive(t)
	c.send(t, sessionCall)
	start, text := sessionToolReply(t, c)
	beacon := start["now"].(approval.Object)["beacon"].(approval.Object)
	if !reflect.DeepEqual(beacon["record_delivery"], blocked) || beacon["approvals"].(approval.Object)["record_delivery"] != nil {
		t.Fatalf("now.beacon: %v", beacon)
	}
	if len(text) > sessionLimit {
		t.Fatalf("session was %d bytes", len(text))
	}
	assertNoRefusalText(t, "start_session", text)
	c.send(t, mcpRulesRequest(t, mcpGetSystemStatus, approval.Object{}))
	status, text := sessionToolReply(t, c)
	if got := status["beacon"].(approval.Object)["record_delivery"]; !reflect.DeepEqual(got, blocked) {
		t.Fatalf("system status: %v", got)
	}
	assertNoRefusalText(t, "get_system_status", text)

	// The explicit resume clears the report, and Signal accepts the head and the record after it.
	must(t, j.ResumeDelivery())
	out, err := j.Drain(t.Context(), recordDeliveryWho, records)
	must(t, err)
	if out.Sent != 1 || out.Stopped != "" || posts.Load() != 2 {
		t.Fatalf("resumed delivery: %+v after %d posts", out, posts.Load())
	}
	c.send(t, sessionCall)
	start, _ = sessionToolReply(t, c)
	if got := start["now"].(approval.Object)["beacon"].(approval.Object)["record_delivery"]; !reflect.DeepEqual(got, approval.Object{"blocked": false}) {
		t.Fatalf("now.beacon after acceptance: %v", got)
	}
	c.finish(t)
	stdout.Reset()
	if !a.printApprovalAttention(t.Context(), dir) || !strings.HasSuffix(stdout.String(), "Record delivery: not blocked\n") {
		t.Fatalf("status after acceptance:\n%s", &stdout)
	}
}

func TestDoctorReportsBlockedRecordDelivery(t *testing.T) {
	f := newDoctorFixture(t)
	j := f.socket(&actsocket.PairedSignal{Origin: f.prep.Origin, Handle: f.prep.Handle})
	records, _ := recordSignal(t)
	stoppedAt := time.Date(2026, 12, 9, 8, 15, 0, 0, time.UTC)
	blockRecordDelivery(t, j, records, time.Now(), stoppedAt)
	r := f.a.inspectDoctor(t.Context(), runtime.GOOS, f.bin, false)
	want := approval.Object{"blocked": true, "type": "app.action.proposed", "action": "agent.run", "stopped_by": "server",
		"status_class": "4xx", "since": stoppedAt.Format(time.RFC3339)}
	if r.exit != 1 || len(r.Findings) != 1 || r.Findings[0].Code != "record_delivery_blocked" || r.Findings[0].Who != "person" ||
		r.Findings[0].Fix != "Record delivery to Signal stopped, and later records wait in order. "+approval.RecordDeliveryGuidance(approval.StoppedByServer) ||
		!reflect.DeepEqual(r.RecordDelivery, want) {
		t.Fatalf("doctor did not report the blocked delivery: %+v", r)
	}
	human := r.human()
	if !strings.Contains(human, "Record delivery: blocked at record type app.action.proposed (agent.run) since "+stoppedAt.Format(time.RFC3339)+"; refused with HTTP 4xx") {
		t.Fatal(human)
	}
	b, err := json.Marshal(r)
	must(t, err)
	assertNoRefusalText(t, "doctor", string(b)+human)

	must(t, j.ResumeDelivery())
	if _, err := j.Drain(t.Context(), recordDeliveryWho, records); err != nil {
		t.Fatal(err)
	}
	r = f.a.inspectDoctor(t.Context(), runtime.GOOS, f.bin, false)
	if r.exit != 0 || len(r.Findings) != 0 || !reflect.DeepEqual(r.RecordDelivery, approval.Object{"blocked": false}) {
		t.Fatalf("doctor still reports a resumed delivery: %+v", r)
	}
}

func TestRecordDeliveryProjectionSaysHowItStopped(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire approval.Object
		line string
	}{
		{"server", approval.Object{"blocked": true, "type": "app.action.executed", "action": "github.merge", "stopped_by": "server",
			"status_class": "4xx", "since": "2026-12-09T08:15:00Z"},
			"since 2026-12-09T08:15:00Z; refused with HTTP 4xx\n  Later records wait in order. " + approval.RecordDeliveryGuidance(approval.StoppedByServer)},
		{"local", approval.Object{"blocked": true, "type": "app.window.opened", "stopped_by": "local", "since": "2026-12-09T08:15:00Z"},
			"blocked at record type app.window.opened since 2026-12-09T08:15:00Z; Beacon stopped it before sending"},
		{"legacy", approval.Object{"blocked": true, "type": "app.runner.finished", "action": "agent.run", "stopped_by": "unknown", "since": nil},
			"since an unknown time; how it stopped is unknown\n  Later records wait in order. " + approval.RecordDeliveryGuidance(approval.StoppedUnknown)},
	} {
		got := projectRecordDelivery(tc.wire)
		if !reflect.DeepEqual(got, tc.wire) {
			t.Fatalf("%s: projected %v", tc.name, got)
		}
		if text := formatRecordDelivery(got); !strings.Contains(text, tc.line) {
			t.Fatalf("%s: %s", tc.name, text)
		}
	}
	for _, bad := range []approval.Object{
		{"blocked": true, "type": "app.action.executed", "stopped_by": "local", "status_class": "4xx", "since": nil},
		{"blocked": true, "type": "app.action.executed", "stopped_by": "server", "since": nil},
		{"blocked": true, "type": "app.action.executed", "stopped_by": "server", "status_class": "4xx", "incompatible": true, "since": nil},
		{"blocked": true, "type": "app.action.executed", "stopped_by": "signal", "since": nil},
		{"blocked": true, "type": "app.action.executed", "stopped_by": "unknown", "since": "yesterday"},
		{"blocked": true, "type": "app.action.executed", "stopped_by": "server", "status_class": "4xx", "error": "server text", "since": nil},
	} {
		if projectRecordDelivery(bad) != nil {
			t.Errorf("accepted %v", bad)
		}
	}
}
