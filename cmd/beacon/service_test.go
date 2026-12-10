package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/logs"
	"github.com/CrossTerra/beacon/internal/queue"
	"github.com/CrossTerra/beacon/internal/runner"
	"github.com/CrossTerra/beacon/internal/service"
	"github.com/CrossTerra/beacon/internal/signal/signaltest"
)

func TestServiceRunPrintsOnlySummaries(t *testing.T) {
	for _, mode := range []string{"send", "dry-run"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			dir := t.TempDir()
			cfg, want := writeSetup(t, dir, h.server.URL, mode, "service-summary")
			a := h.app(h.egressList(cfg))
			args := []string{"run", "--once", "--bodies", "--config", cfg}
			readOutput := h.stdout.String
			if mode == "send" {
				args = append(args, "--summary")
			} else {
				// A plist installed before --summary was added still uses the standard stdout log.
				state := filepath.Join(dir, "state")
				must(t, os.MkdirAll(state, 0o700))
				logPath := filepath.Join(state, service.StdoutName)
				log, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE, 0o600)
				must(t, err)
				t.Cleanup(func() { _ = log.Close() })
				a.stdout = log
				readOutput = func() string {
					data, err := os.ReadFile(logPath)
					must(t, err)
					return string(data)
				}
			}
			if h.run(a, args...) != 0 {
				t.Fatal(h.stderr.String())
			}
			out := readOutput()
			if !strings.Contains(out, "Items:") || (mode == "send" && !strings.Contains(out, "Pending:")) {
				t.Fatalf("missing pass summary: %s", out)
			}
			for _, item := range want {
				if strings.Contains(out, item.key) || (item.rule != "" && strings.Contains(out, item.rule)) {
					t.Fatal("the service log contains an item key or matched rule name")
				}
			}
			if strings.Contains(out, `"subject"`) {
				t.Fatal("the service log contains an item body")
			}
		})
	}
}

func TestServiceStatusParsing(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700)) // exercise the status read for a private directory under any umask
	cfg, _ := writeSetup(t, dir, h.server.URL, "dry-run", "st")
	a := h.app(nil)
	if err := service.WritePass(filepath.Join(dir, "state"), service.Pass{
		At: time.Date(2026, 11, 10, 15, 4, 5, 0, time.UTC), Outcome: "ok", Lease: service.LeaseHeld, Holder: "0123456789abcdef",
	}); err != nil {
		t.Fatal(err)
	}
	if code := h.run(a, "status", "--config", cfg); code != 0 {
		t.Fatal(h.stderr.String())
	}
	want := "Approval status: unavailable\nlast_pass: 2026-11-10T15:04:05Z\noutcome: ok\nlease: held\nholder: 0123456789abcdef\nheld: unknown\n"
	if h.stdout.String() != want {
		t.Fatalf("status:\n%s", h.stdout.String())
	}

	// A pass that counted the hold queue: one count per source and reason, never keys, rules or content.
	state := filepath.Join(dir, "state")
	counts := []queue.HeldCount{
		{Source: "calendar", Reason: "binding_missing", Items: 1}, {Source: "drive", Reason: "prefix_unrestricted", Items: 2},
		{Source: "github", Reason: queue.HeldRule, Items: 3}, {Source: "gmail", Reason: "body_needs_seal", Items: 4},
		{Source: "gmail", Reason: "prefix_unconfirmed", Items: 5}, {Source: "slack", Reason: "sensitive_shared", Items: 6},
		{Source: "slack", Reason: queue.HeldUnlabelled, Items: 7},
	}
	a.recordPass(state, "", &runner.Report{Held: counts, HeldCounted: true, WithheldCounted: true}, "ok", nil)
	heldLines := "held: 28, not sent (held items cannot be released yet)\nheld: calendar binding_missing 1\nheld: drive prefix_unrestricted 2\n" +
		"held: github hold 3\nheld: gmail body_needs_seal 4\nheld: gmail prefix_unconfirmed 5\nheld: slack sensitive_shared 6\nheld: slack unlabelled 7\n"
	for range 2 {
		if code := h.run(a, "status", "--config", cfg); code != 0 {
			t.Fatal(h.stderr.String())
		}
		if out := h.stdout.String(); !strings.HasSuffix(out, heldLines) {
			t.Fatalf("status:\n%s", out)
		}
		// A failed start that counted nothing keeps the last count rather than reporting none.
		a.recordPass(state, "", nil, "source_failed", nil)
	}

	// A tampered record is not printed.
	if err := os.WriteFile(filepath.Join(dir, "state", service.PassName), []byte("{\"at\":\"2026-11-10T15:04:05Z\",\"outcome\":\"ok\\nfixture:chat:1\",\"lease\":\"held\",\"holder\":\"not-an-id\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run(a, "status", "--config", cfg); code != 0 {
		t.Fatal(h.stderr.String())
	}
	out := h.stdout.String()
	if strings.Contains(out, "fixture") || strings.Contains(out, "not-an-id") || !strings.Contains(out, "last_pass: unreadable\n") {
		t.Fatalf("status:\n%s", out)
	}

	if err := os.Remove(filepath.Join(dir, "state", service.PassName)); err != nil {
		t.Fatal(err)
	}
	if code := h.run(a, "status", "--config", cfg); code != 0 {
		t.Fatal(h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "last_pass: none\n") {
		t.Fatalf("status:\n%s", h.stdout.String())
	}
}

func TestStatusAndLogsIgnoreBrokenRules(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg, _ := writeSetup(t, dir, h.server.URL, "dry-run", "broken")
	if err := os.WriteFile(filepath.Join(dir, "rules.yaml"), []byte("rules: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	if err := service.WritePass(state, service.Pass{
		At: time.Date(2026, 11, 10, 15, 4, 5, 0, time.UTC), Outcome: "ok", Lease: service.LeaseOther,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, service.StderrName), []byte("{\"msg\":\"run_finished\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := h.app(nil)
	if code := h.run(a, "status", "--config", cfg); code != 0 {
		t.Fatal(h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "last_pass: 2026-11-10T15:04:05Z\n") || !strings.Contains(h.stdout.String(), "holder: another instance\n") {
		t.Fatalf("status hid the pass:\n%s", h.stdout.String())
	}
	must(t, os.WriteFile(filepath.Join(h.logs, "collector.log"), []byte("Items: 0 send\n"), 0o600))
	h.stdout.Reset()
	if code := h.run(a, "logs"); code != 0 || h.stdout.String() != "Items: 0 send\n" {
		t.Fatalf("logs: %d\n%s%s", code, h.stdout.String(), h.stderr.String())
	}
}

func TestServiceLogs(t *testing.T) {
	h := newHarness(t)
	a := h.app(nil)
	if code := h.run(a, "logs"); code != 0 || h.stdout.String() != "no collector log yet\n" {
		t.Fatalf("logs: %d\n%s%s", code, h.stdout.String(), h.stderr.String())
	}
	must(t, os.WriteFile(filepath.Join(h.logs, "collector.log"), []byte("collector-line\n"), 0o600))
	h.stdout.Reset()
	if code := h.run(a, "logs"); code != 0 || h.stdout.String() != "collector-line\n" {
		t.Fatalf("logs: %d\n%s%s", code, h.stdout.String(), h.stderr.String())
	}
}

// tether appends the collector's standard output to the collector log. The collector prints summaries only there,
// and rotates the file in place once it reaches the size limit, keeping one previous file.
func TestCollectorLogSummariesAndRotation(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg, want := writeSetup(t, dir, h.server.URL, "dry-run", "collector-log")
	a := h.app(h.egressList(cfg))
	path := filepath.Join(h.logs, "collector.log")
	old := bytes.Repeat([]byte("old summary\n"), service.LogMaxBytes/12+1)
	must(t, os.WriteFile(path, old, 0o600))
	log, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	must(t, err)
	t.Cleanup(func() { _ = log.Close() })
	a.stdout = log
	// No --summary: writing to the collector log alone keeps item details out of it.
	if h.run(a, "run", "--once", "--bodies", "--config", cfg) != 0 {
		t.Fatal(h.stderr.String())
	}
	if prev := mustRead(t, path+".1"); !bytes.Equal(prev, old) {
		t.Fatalf("previous log not kept: %d bytes", len(prev))
	}
	out := string(mustRead(t, path))
	if !strings.Contains(out, "Items:") || strings.Contains(out, "old summary") || strings.Contains(out, `"subject"`) {
		t.Fatalf("collector log:\n%s", out)
	}
	for _, item := range want {
		if strings.Contains(out, item.key) || (item.rule != "" && strings.Contains(out, item.rule)) {
			t.Fatal("the collector log contains an item key or matched rule name")
		}
	}
}

func TestRunLoopSIGTERMFinishesCurrentSend(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg, want := writeSetup(t, dir, h.server.URL, "send", "term")
	data, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, append(data, []byte("poll_interval: 50ms\nlease:\n  period: 1m\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var mu sync.Mutex
	var events int
	h.server.Script = func(_ int, req signaltest.Request) signaltest.Reply {
		if strings.HasPrefix(req.Key, "claim:") {
			return signaltest.Reply{}
		}
		mu.Lock()
		events++
		n := events
		mu.Unlock()
		if n == 1 {
			once.Do(func() { close(started) })
			<-release
		}
		return signaltest.Reply{}
	}
	term, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := h.app(h.egressList(cfg))
	a.term = term
	done := make(chan int, 1)
	go func() {
		done <- a.main(context.Background(), []string{"run", "--config", cfg})
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("send did not start")
	}
	cancel()
	close(release)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d\n%s\n%s", code, h.stdout.String(), h.stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not exit after SIGTERM")
	}
	mu.Lock()
	n := events
	mu.Unlock()
	if n != 1 {
		t.Fatalf("event sends %d, want the in-flight send only", n)
	}
	if !strings.Contains(h.stderr.String(), `"msg":"run_stopped"`) {
		t.Fatalf("no run_stopped:\n%s", h.stderr.String())
	}
	pass, err := service.ReadPass(filepath.Join(dir, "state"))
	if err != nil || pass.Outcome != "stopped" || pass.Lease != service.LeaseHeld || pass.Holder == "" {
		t.Fatalf("pass %+v err %v", pass, err)
	}
	if strings.Contains(h.stderr.String(), "UNLISTED-SECRET") || strings.Contains(string(mustRead(t, filepath.Join(dir, "state", service.PassName))), want[0].key) {
		t.Fatal("pass record or log contains item content")
	}
}

func TestDryRunLoopStopsOnSIGTERMWithoutWriting(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg, _ := writeSetup(t, dir, h.server.URL, "dry-run", "loop")
	data, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, append(data, []byte("poll_interval: 30s\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	term, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := h.app(h.egressList(cfg))
	a.term = term
	saw := make(chan struct{})
	var once sync.Once
	var buf syncBuf
	a.stdout = &watchWriter{buf: &buf, saw: saw, once: &once, needle: "Dry run"}
	done := make(chan int, 1)
	go func() {
		done <- a.main(context.Background(), []string{"run", "--config", cfg})
	}()
	select {
	case <-saw:
	case code := <-done:
		t.Fatalf("exited %d before the loop could be stopped\n%s", code, h.stderr.String())
	case <-time.After(10 * time.Second):
		t.Fatal("no pass")
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, h.stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dry run did not exit after SIGTERM")
	}
	if _, err := os.Stat(filepath.Join(dir, "state", service.PassName)); !os.IsNotExist(err) {
		t.Fatal("dry run wrote a pass record")
	}
	if !strings.Contains(h.stderr.String(), `"msg":"run_stopped"`) {
		t.Fatalf("no run_stopped:\n%s", h.stderr.String())
	}
}

func TestRunRefusesRoot(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg, _ := writeSetup(t, dir, h.server.URL, "dry-run", "root")
	a := h.app(nil)
	a.euid = func() int { return 0 }
	if code := a.main(context.Background(), []string{"run", "--once", "--config", cfg}); code == 0 || !strings.Contains(h.stderr.String(), "refusing to run as root") {
		t.Fatalf("exit %d\n%s", code, h.stderr.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "state")); !os.IsNotExist(err) {
		t.Fatal("root run created state")
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

type watchWriter struct {
	buf    *syncBuf
	saw    chan struct{}
	once   *sync.Once
	needle string
}

func (w *watchWriter) Write(p []byte) (int, error) {
	n, err := w.buf.Write(p)
	w.buf.mu.Lock()
	got := strings.Contains(w.buf.b.String(), w.needle)
	w.buf.mu.Unlock()
	if got {
		w.once.Do(func() { close(w.saw) })
	}
	return n, err
}

const refusedCollectorFixture = "sig_wrong"

func newRefusedCollectorHarness(t *testing.T) *harness {
	t.Helper()
	// The recorder expects the presented credential, but the fake must refuse it.
	h := newHarness(t, refusedCollectorFixture)
	h.store.Put("test", refusedCollectorFixture)
	return h
}

func TestPersistentFailureBacksOff(t *testing.T) {
	h := newRefusedCollectorHarness(t)
	dir := t.TempDir()
	cfg, _ := writeSetup(t, dir, h.server.URL, "send", "backoff")
	data, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, append(data, []byte("poll_interval: 50ms\nlease:\n  period: 1m\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	var slept []time.Duration
	a := h.app(h.egressList(cfg))
	a.sleep = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		return nil
	}
	if code := a.main(context.Background(), []string{"run", "--config", cfg}); code == 0 {
		t.Fatal("expected non-zero")
	}
	if len(slept) != 1 || slept[0] != 50*time.Millisecond {
		t.Fatalf("slept %v", slept)
	}
	pass, err := service.ReadPass(filepath.Join(dir, "state"))
	if err != nil || pass.Outcome != "unauthorized" || pass.Failures != 1 {
		t.Fatalf("%+v %v", pass, err)
	}
	if strings.Contains(string(mustRead(t, filepath.Join(dir, "state", service.PassName))), refusedCollectorFixture) {
		t.Fatal("pass record contains the token")
	}
	a = h.app(h.egressList(cfg))
	slept = nil
	a.sleep = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		return nil
	}
	if code := a.main(context.Background(), []string{"run", "--config", cfg}); code == 0 {
		t.Fatal("expected non-zero")
	}
	if len(slept) != 1 || slept[0] != 100*time.Millisecond {
		t.Fatalf("second slept %v", slept)
	}
	pass, err = service.ReadPass(filepath.Join(dir, "state"))
	if err != nil || pass.Failures != 2 {
		t.Fatalf("%+v %v", pass, err)
	}
}

func TestRulesFailureRecordsPass(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	cfg, _ := writeSetup(t, dir, h.server.URL, "send", "rules")
	data, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, append(data, []byte("poll_interval: 50ms\nlease:\n  period: 1m\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules.yaml"), []byte("rules: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var slept []time.Duration
	a := h.app(nil)
	a.sleep = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		return nil
	}
	if code := a.main(context.Background(), []string{"run", "--config", cfg}); code == 0 {
		t.Fatal("expected non-zero")
	}
	if len(slept) != 1 || slept[0] != 50*time.Millisecond {
		t.Fatalf("slept %v, stderr %s", slept, h.stderr.String())
	}
	pass, err := service.ReadPass(filepath.Join(dir, "state"))
	if err != nil || pass.Outcome != "config" || pass.Failures != 1 {
		t.Fatalf("%+v %v", pass, err)
	}
	slept = nil
	a = h.app(nil)
	a.sleep = func(context.Context, time.Duration) error {
		slept = append(slept, time.Second)
		return nil
	}
	if code := a.main(context.Background(), []string{"run", "--first", "--config", cfg}); code == 0 || len(slept) != 0 {
		t.Fatalf("--first waited: exit %d slept %v\n%s", code, slept, h.stderr.String())
	}
}

func TestBackoffSIGINTIsNotACleanStop(t *testing.T) {
	h := newRefusedCollectorHarness(t)
	dir := t.TempDir()
	cfg, _ := writeSetup(t, dir, h.server.URL, "send", "sigint")
	interrupt, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := h.app(h.egressList(cfg))
	a.interrupt = interrupt
	a.sleep = func(ctx context.Context, _ time.Duration) error {
		cancel()
		<-ctx.Done()
		return ctx.Err()
	}
	if code := a.main(context.Background(), []string{"run", "--config", cfg}); code == 0 || !strings.Contains(h.stderr.String(), "Signal refused the key") {
		t.Fatalf("exit %d\n%s", code, h.stderr.String())
	}
}

func TestBackoffStopsOnSIGTERM(t *testing.T) {
	h := newRefusedCollectorHarness(t)
	dir := t.TempDir()
	cfg, _ := writeSetup(t, dir, h.server.URL, "send", "backterm")
	term, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	a := h.app(h.egressList(cfg))
	a.term = term
	var once sync.Once
	a.sleep = func(ctx context.Context, _ time.Duration) error {
		once.Do(func() { close(entered) })
		<-ctx.Done()
		return ctx.Err()
	}
	done := make(chan int, 1)
	go func() {
		done <- a.main(context.Background(), []string{"run", "--config", cfg})
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("backoff did not start")
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d\n%s", code, h.stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not exit")
	}
	pass, err := service.ReadPass(filepath.Join(dir, "state"))
	if err != nil || pass.Outcome != "unauthorized" {
		t.Fatalf("%+v %v", pass, err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// More withheld rows than a pass record keeps must not cost the record, and with it the held counts.
func TestRecordPassBoundsWithheldRowsAndKeepsHeldCounts(t *testing.T) {
	h := newHarness(t)
	a := h.app(nil)
	state := t.TempDir()
	rep := &runner.Report{HeldCounted: true, WithheldCounted: true, Held: []queue.HeldCount{{Source: "gmail", Reason: queue.HeldRule, Items: 3}}}
	for i := range service.MaxWithheld + 1 {
		rep.Withheld = append(rep.Withheld, runner.Withheld{Source: fmt.Sprintf("source_%02d", i), Prefix: "gmail:*", Reason: logs.ReasonUnconfirmed})
	}
	rep.Withheld = append(rep.Withheld, runner.Withheld{Source: "Not A Name", Prefix: "gmail:*", Reason: logs.ReasonUnconfirmed})
	a.recordPass(state, "", rep, "ok", nil)
	pass, err := service.ReadPass(state)
	if err != nil || pass.Held == nil || pass.Held.Items != 3 || len(pass.Withheld) != service.MaxWithheld || !pass.WithheldIncomplete() {
		t.Fatalf("pass record: %v %+v", err, pass)
	}
	if out := service.FormatPass(pass, nil); !strings.Contains(out, "withheld: more rows not listed\n") || !strings.Contains(out, "held: 3, not sent") {
		t.Fatalf("status:\n%s", out)
	}
	// A later partial pass for another source keeps the omission it carries forward.
	a.recordPass(state, "", &runner.Report{WithheldCounted: true}, "ok", []string{"source_00"})
	if pass, err = service.ReadPass(state); err != nil || len(pass.Withheld) != service.MaxWithheld-1 || !pass.WithheldIncomplete() || pass.Held.Items != 3 {
		t.Fatalf("carried pass record: %v %+v", err, pass)
	}
}

// An omission is tracked by source and clears once each affected source reports again.
func TestRecordPassClearsWithheldOmissionsAsSourcesRefresh(t *testing.T) {
	h := newHarness(t)
	a := h.app(nil)
	state := t.TempDir()
	busy := &runner.Report{WithheldCounted: true}
	for range service.MaxWithheld + 1 {
		busy.Withheld = append(busy.Withheld, runner.Withheld{Source: "slack", Prefix: "slack:dm:*", Reason: logs.ReasonUnconfirmed})
	}
	a.recordPass(state, "", busy, "ok", []string{"slack"})
	pass, err := service.ReadPass(state)
	if err != nil || !pass.WithheldIncomplete() || len(pass.Withheld) != service.MaxWithheld {
		t.Fatalf("omission not recorded: %v %+v", err, pass)
	}
	a.recordPass(state, "", &runner.Report{WithheldCounted: true}, "ok", []string{"gmail"})
	if pass, err = service.ReadPass(state); err != nil || !pass.WithheldIncomplete() {
		t.Fatalf("another source's pass cleared the omission: %v %+v", err, pass)
	}
	a.recordPass(state, "", &runner.Report{WithheldCounted: true}, "ok", []string{"slack"})
	if pass, err = service.ReadPass(state); err != nil || pass.WithheldIncomplete() || len(pass.Withheld) != 0 {
		t.Fatalf("the omission outlived the source's next pass: %v %+v", err, pass)
	}
	if out := service.FormatPass(pass, nil); strings.Contains(out, "more rows not listed") {
		t.Fatalf("status:\n%s", out)
	}
}

// A failure recorded with no source report keeps the withheld rows and omissions it did not refresh.
func TestRecordPassFailureWithoutReportKeepsWithheld(t *testing.T) {
	h := newHarness(t)
	a := h.app(nil)
	state := t.TempDir()
	busy := &runner.Report{WithheldCounted: true}
	for range service.MaxWithheld + 1 {
		busy.Withheld = append(busy.Withheld, runner.Withheld{Source: "slack", Prefix: "slack:dm:*", Reason: logs.ReasonUnconfirmed})
	}
	a.recordPass(state, "", busy, "ok", []string{"slack"})
	a.recordPass(state, "", nil, "source_failed", nil)
	pass, err := service.ReadPass(state)
	if err != nil || pass.Outcome != "source_failed" || len(pass.Withheld) != service.MaxWithheld || !pass.WithheldIncomplete() {
		t.Fatalf("a failure without a report erased withheld state: %v %+v", err, pass)
	}
}

// Omissions past the cap stay visible until a pass refreshes every source.
func TestRecordPassKeepsWithheldOverflowUntilAFullPass(t *testing.T) {
	h := newHarness(t)
	a := h.app(nil)
	state := t.TempDir()
	rep := &runner.Report{WithheldCounted: true}
	for range service.MaxWithheld {
		rep.Withheld = append(rep.Withheld, runner.Withheld{Source: "kept", Prefix: "gmail:*", Reason: logs.ReasonUnconfirmed})
	}
	for i := range service.MaxHeldCounts + 1 {
		rep.Withheld = append(rep.Withheld, runner.Withheld{Source: fmt.Sprintf("source_%02d", i), Prefix: "gmail:*", Reason: logs.ReasonUnconfirmed})
	}
	a.recordPass(state, "", rep, "ok", nil)
	pass, err := service.ReadPass(state)
	if err != nil || len(pass.WithheldOmitted) != service.MaxHeldCounts || !pass.WithheldOverflow {
		t.Fatalf("overflow not recorded: %v %+v", err, pass)
	}
	// Refreshing every listed source one at a time leaves the unlisted one unaccounted for.
	for _, key := range pass.WithheldOmitted {
		a.recordPass(state, "", &runner.Report{WithheldCounted: true}, "ok", []string{key})
	}
	if pass, err = service.ReadPass(state); err != nil || len(pass.WithheldOmitted) != 0 || !pass.WithheldIncomplete() {
		t.Fatalf("the overflowed omission was lost: %v %+v", err, pass)
	}
	a.recordPass(state, "", &runner.Report{WithheldCounted: true}, "ok", nil)
	if pass, err = service.ReadPass(state); err != nil || pass.WithheldIncomplete() {
		t.Fatalf("a full pass did not clear the overflow: %v %+v", err, pass)
	}
}

// A full pass interrupted before its withheld accounting (for example during the restriction read) returns a
// report, but it refreshed nothing: prior rows, omissions and the overflow marker stay.
func TestRecordPassInterruptedReportKeepsWithheld(t *testing.T) {
	h := newHarness(t)
	a := h.app(nil)
	state := t.TempDir()
	rep := &runner.Report{WithheldCounted: true}
	for range service.MaxWithheld {
		rep.Withheld = append(rep.Withheld, runner.Withheld{Source: "kept", Prefix: "gmail:*", Reason: logs.ReasonUnconfirmed})
	}
	for i := range service.MaxHeldCounts + 1 {
		rep.Withheld = append(rep.Withheld, runner.Withheld{Source: fmt.Sprintf("source_%02d", i), Prefix: "gmail:*", Reason: logs.ReasonUnconfirmed})
	}
	a.recordPass(state, "", rep, "ok", nil)
	for _, sources := range [][]string{nil, {"kept"}} {
		a.recordPass(state, "", &runner.Report{Send: true}, "stopped", sources)
		pass, err := service.ReadPass(state)
		if err != nil || len(pass.Withheld) != service.MaxWithheld || len(pass.WithheldOmitted) != service.MaxHeldCounts || !pass.WithheldOverflow {
			t.Fatalf("an interrupted pass for %v erased withheld state: %v %+v", sources, err, pass)
		}
	}
}
