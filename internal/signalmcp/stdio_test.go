package signalmcp

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

func fixture(t *testing.T) (Binding, string) {
	t.Helper()
	root := t.TempDir()
	state, receipts := filepath.Join(root, "state"), filepath.Join(root, "receipts")
	for _, dir := range []string{state, receipts} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return Binding{StateDir: state, Checkout: "fixture-work", Model: "fake/model", Session: "fixture/path"}, receipts
}

func TestReceiptBindingAndLock(t *testing.T) {
	b, dir := fixture(t)
	s, err := openSlot(b, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.lock.Close()
	if other, err := openSlot(b, dir); err == nil {
		other.lock.Close()
		t.Fatal("another process could open the same slot")
	}
	if err := s.save(receipt{}); err != nil {
		t.Fatal(err)
	}
	s.lock.Close()
	canonical, err := filepath.EvalSymlinks(dir)
	if err != nil || filepath.Dir(s.path) != canonical {
		t.Fatal("session label controlled the path")
	}
	for _, rebind := range []func(*Binding){
		func(b *Binding) { b.Checkout = "other" },
		func(b *Binding) { b.Model = "other/model" },
		func(b *Binding) { b.StateDir = dir },
	} {
		changed := b
		rebind(&changed)
		if other, err := openSlot(changed, dir); err == nil {
			other.lock.Close()
			t.Fatal("changed launch binding reopened the slot")
		}
	}
	if err := os.Chmod(s.path, 0o644); err != nil {
		t.Fatal(err)
	}
	if other, err := openSlot(b, dir); err == nil {
		other.lock.Close()
		t.Fatal("nonprivate receipt was reopened")
	}
	if err := os.Chmod(s.path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.path, []byte(`{"format":1`), 0o600); err != nil {
		t.Fatal(err)
	}
	if other, err := openSlot(b, dir); err == nil {
		other.lock.Close()
		t.Fatal("corrupt receipt was treated as an empty slot")
	}
}

func TestReceiptReadRevalidatesHandoff(t *testing.T) {
	b, dir := fixture(t)
	origin, err := approval.ParseOrigin(approval.LocalOrigin, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := localstate.Save(b.StateDir, origin); err != nil {
		t.Fatal(err)
	}
	open := func() *slot {
		s, err := openSlot(b, dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.lock.Close() })
		return s
	}
	const id = "apr_01m7wyd4m0f858m2ga1850m2ga"
	const runner = "run_01m7wyd4m0f858m2ga1850m2gb"
	link := origin.URL() + "/p/" + id
	s := open()
	if err := s.save(recordedReceipt(id, approval.Object{"review_url": link, "runner_id": runner})); err != nil {
		t.Fatal(err)
	}
	s.lock.Close()
	s = open()
	if s.current.runnerID != runner || s.summary()["review_url"] != link {
		t.Fatal("did not reload the handoff")
	}
	if err := os.Remove(filepath.Join(b.StateDir, "settings.json")); err != nil {
		t.Fatal(err)
	}
	if o := s.summary(); o["review_url"] != nil || o["proposal_id"] != id {
		t.Fatal("receipt read used a cached origin or lost the proposal", o)
	}
	// A malformed optional runner ID on disk must not become a correlation ID or erase the proposal.
	raw, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := approval.WritePrivate(s.path, bytes.Replace(raw, []byte(runner), []byte(id), 1)); err != nil {
		t.Fatal(err)
	}
	s.lock.Close()
	s = open()
	if s.current.runnerID != "" || s.current.id != id {
		t.Fatal("malformed runner ID was loaded or invalidated the proposal")
	}
}

func TestModelUnavailableReceipt(t *testing.T) {
	b, dir := fixture(t)
	b.Model = "fake/model#high"
	s, err := openSlot(b, dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = (&server{slot: s}).finishSubmission(t.Context(), approval.Object{"error": "model_unavailable"}, s.save)
	s.lock.Close()
	if err != nil {
		t.Fatal(err)
	}
	s, err = openSlot(b, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.lock.Close()
	if got := s.summary(); got["submission"] != "refused" || got["reason"] != "model_unavailable" {
		t.Fatalf("model refusal did not survive reopening: %v", got)
	}
}

func TestHostSlotRejectsReplacedLock(t *testing.T) {
	b, dir := fixture(t)
	host := &hostBinding{path: filepath.Join(dir, "binding.json"), proposal: b}
	if err := approval.WritePrivate(host.path, []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	base := hostSlotBase(host.path)
	s, err := lockSlot(b, base, host)
	if err != nil {
		t.Fatal(err)
	}
	defer s.lock.Close()
	if err := os.Rename(base+".lock", base+".held"); err != nil {
		t.Fatal(err)
	}
	if err := approval.WritePrivate(base+".lock", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.save(receipt{}); !errors.Is(err, errReceipt) {
		t.Fatal("saved a receipt without its named lock")
	}
	if _, err := os.Lstat(base + ".json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the unlocked path was modified")
	}
}

func TestStdioBadFramesCannotConsumeSlot(t *testing.T) {
	b, dir := fixture(t)
	const input = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fake","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"propose_agent_run","arguments":{"prompt":"\ud800","reason":"fake"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"propose_agent_run","arguments":{"prompt":"first","prompt":"second","reason":"fake"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_run_receipt","arguments":{}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"propose_agent_run","arguments":{"prompt":"no newline","reason":"fake"}}}`
	var out bytes.Buffer
	if err := Serve(t.Context(), strings.NewReader(input), &out, b, dir); err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), "\n") != 4 || strings.Count(out.String(), `"code":-32600`) != 2 ||
		!strings.Contains(out.String(), `\"submission\":\"not_submitted\"`) {
		t.Fatal("malformed Unicode, duplicate field or incomplete frame was accepted", out.String())
	}
	if err := Serve(t.Context(), strings.NewReader(strings.Repeat(" ", actsocket.FrameMax)+"\n"), &out, b, dir); err == nil {
		t.Fatal("unbounded frame was accepted")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) != 0 {
		t.Fatal("invalid input consumed the submission slot", files, err)
	}
}

func TestStatusProjectionRejectsForeignOrUnrecognizedReply(t *testing.T) {
	const ownID = "apr_01m7wyd4m0f858m2ga1850m2ga"
	for _, reply := range []approval.Object{
		{"id": "apr_01m7wyd4m0f858m2ga1850m2gb", "version": int64(2), "status": "declined"},
		{"id": ownID, "version": int64(2), "status": "untrusted"},
		{"id": ownID, "version": int64(0), "status": "declined"},
		{"id": ownID, "version": int64(1), "status": "pending", "error": "unavailable"},
	} {
		if _, _, ok := beaconStatus(reply, ownID); ok {
			t.Fatalf("accepted invalid status reply %v", reply)
		}
	}
}
