package actionexec

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

func TestRunSettingsRefusePathsAndModelsOutsideTheSchema(t *testing.T) {
	dir := t.TempDir()
	if got, err := LoadRunSettings(dir); got != nil || err != nil {
		t.Fatalf("absent settings = %v, %v", got, err)
	}
	s := `{"opencode":"/program/opencode","models":["fixture/model"],"checkouts":[{"name":"test","path":"/checkouts/test"}]}`
	path := filepath.Join(dir, runSettingsName)
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadRunSettings(dir); err != nil || got.Checkouts[0].Name != "test" {
		t.Fatalf("valid settings = %v, %v", got, err)
	}
	for _, change := range [][2]string{
		{`"/program/opencode"`, `"opencode"`}, {`"/checkouts/test"`, `"test"`},
		{`"fixture/model"`, `"--fixture/model"`}, {`"test"`, `"../test"`},
		{`"name":"test"`, `"name":"test","name":"another"`}, {`"models":`, `"unknown":`},
	} {
		if err := os.WriteFile(path, []byte(strings.Replace(s, change[0], change[1], 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := LoadRunSettings(dir); got != nil || !errors.Is(err, errRunSettings) {
			t.Errorf("accepted invalid %s: %v", change[0], err)
		}
	}
}

func TestRunSettingsModelVariants(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, runSettingsName)
	for _, tc := range []struct {
		suffix string
		valid  bool
	}{
		{"#high", true}, {"#" + strings.Repeat("a", 29) + "0_-", true},
		{"#", false}, {"#High", false}, {"#" + strings.Repeat("a", 33), false},
		{"#high#low", false}, {"#hi gh", false}, {"#high\n", false},
	} {
		model := "fixture/model" + tc.suffix
		settings := `{"opencode":"/program/opencode","models":[` + strconv.Quote(model) + `],"checkouts":[{"name":"test","path":"/checkouts/test"}]}`
		if err := os.WriteFile(path, []byte(settings), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ReadRunSettings(dir)
		if tc.valid {
			if err != nil || got == nil || len(got.Models) != 1 || got.Models[0] != model {
				t.Errorf("valid model %q not preserved: %v, %v", model, got, err)
			}
		} else if got != nil || !errors.Is(err, errRunSettings) {
			t.Errorf("malformed model %q: %v, %v", model, got, err)
		}
	}
}

func TestRunSettingsErrorDetails(t *testing.T) {
	const valid = `{"models":["fixture/model"],"checkouts":[{"name":"work","path":"/work"}]}`
	for _, tc := range []struct {
		name, before, after, detail string
		mode                        os.FileMode
	}{
		{"wrong type", `["fixture/model"]`, `"SECRET"`, "models: wrong JSON type", 0o600},
		{"unknown field", `"models":`, `"SECRET":`, "JSON: contains an unknown setting", 0o600},
		{"checkout path", `"/work"`, `"SECRET"`, "checkouts[0].path: use a clean absolute checkout path", 0o600},
		{"PATH entry", `"models":`, `"path":["SECRET"],"models":`, "path[0]: use a clean absolute directory path", 0o600},
		{"permissions", "", "", "file permissions:", 0o644},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, runSettingsName)
			checkWorktreeFixture(t, os.WriteFile(path, []byte(strings.Replace(valid, tc.before, tc.after, 1)), 0o600))
			checkWorktreeFixture(t, os.Chmod(path, tc.mode))
			got, err := ReadRunSettings(dir)
			if got != nil || !errors.Is(err, errRunSettings) || !strings.Contains(err.Error(), tc.detail) || strings.Contains(err.Error(), "SECRET") {
				t.Fatalf("wanted a redacted %s error, got %v", tc.detail, err)
			}
		})
	}
}

func TestCheckoutBranchReadsWorktreeAndDetachedHead(t *testing.T) {
	dir := t.TempDir()
	pin, err := supervisor.PinDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	if got, err := pin.Branch(); err != nil || got != "none" {
		t.Fatalf("branch = %q: %v", got, err)
	}
	if err := os.Mkdir(filepath.Join(dir, "worktree"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".git"), []byte("gitdir: worktree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range [][2]string{{"ref: refs/heads/review/part-4\n", "review/part-4"}, {strings.Repeat("a", 40), "detached:" + strings.Repeat("a", 40)}} {
		if err := os.WriteFile(filepath.Join(dir, "worktree", "HEAD"), []byte(tc[0]), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := pin.Branch(); err != nil || got != tc[1] {
			t.Fatalf("branch = %q, want %q: %v", got, tc[1], err)
		}
	}
}

func TestCheckoutFactsStayWithTheHeldDirectory(t *testing.T) {
	dir := t.TempDir()
	checkout := filepath.Join(dir, "checkout")
	moved := filepath.Join(dir, "renamed")
	setBranch := func(name string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(checkout, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(checkout, ".git", "HEAD"), []byte("ref: refs/heads/"+name+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setBranch("approved")
	pin, err := supervisor.PinDirectory(checkout)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	if err := os.Rename(checkout, moved); err != nil {
		t.Fatal(err)
	}
	setBranch("replacement")
	if branch, err := pin.Branch(); err != nil || pin.MatchesPath() || branch != "approved" {
		t.Fatal("the held directory followed the replacement instead of the approved branch")
	}
}

func TestSuccessfulExitCannotReportAnOversizePrefix(t *testing.T) {
	for _, name := range []string{"output", "errors"} {
		t.Run(name, func(t *testing.T) {
			files := fixtureOutputs(t)
			if _, err := files.Stdout.WriteString(`{"type":"text","part":{"messageID":"m1","id":"p1","text":"Not the final report."}}` + "\n"); err != nil {
				t.Fatal(err)
			}
			f := files.Stdout
			if name == "errors" {
				f = files.Stderr
			}
			if err := f.Truncate(runOutputLimit + 1); err != nil {
				t.Fatal(err)
			}
			event := runOutcome(files, supervisor.LeaderExit{Code: 0}, false) // no periodic output check ran
			if event.Kind != approval.RunnerFailed || event.Error != "output_too_large" || event.Text != "" {
				t.Fatal("the first part of oversized output was reported as a successful result")
			}
		})
	}
}

func fixtureOutputs(t *testing.T) *supervisor.OutputFiles {
	t.Helper()
	dir := t.TempDir()
	open := func(name string) *os.File {
		f, err := approval.OpenPrivate(filepath.Join(dir, name), os.O_RDWR|os.O_CREATE|os.O_EXCL)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	return &supervisor.OutputFiles{Stdout: open("output"), Stderr: open("errors")}
}

func TestRunOutcomeMeasuresAndReadsThePinnedOutput(t *testing.T) {
	f := fixtureOutputs(t)
	path := f.Stdout.Name()
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	written, err := f.Stdout.WriteString(`{"type":"text","part":{"messageID":"m1","id":"p1","text":"The pinned report."}}
{"type":"step_finish","part":{"id":"p2","messageID":"m1","cost":0.125,"tokens":{"input":100,"output":25}}}
`)
	if err != nil {
		t.Fatal(err)
	}
	if got := runOutcome(f, supervisor.LeaderExit{}, false); got.Kind != approval.RunnerFinished || got.Text != "The pinned report." || got.SpendUSD != 0.125 {
		t.Fatal("report followed the path instead of its pinned descriptor")
	}
	if got := runOutcome(f, supervisor.LeaderExit{Code: 1}, false); got.Kind != approval.RunnerFailed || got.SpendUSD != 0.125 {
		t.Fatalf("failed run lost reported spend: %+v", got)
	}
	if got := runOutcome(f, supervisor.LeaderExit{Reason: "stopped_at_quit"}, false); got.Error != "stopped_at_quit" ||
		got.Text != "Beacon stopped while the run was working." || got.SpendUSD != 0.125 {
		t.Fatalf("stopped run lost its fixed detail or reported spend: %+v", got)
	}
	if at, err := f.Stdout.Seek(0, 1); err != nil || at != int64(written) {
		t.Fatal("a report read changed the writer's offset")
	}
	if err := f.Stdout.Truncate(runOutputLimit + 1); err != nil {
		t.Fatal(err)
	}
	if got := runOutcome(f, supervisor.LeaderExit{}, false); got.Error != "output_too_large" {
		t.Fatal("output size followed the replacement path")
	}
	if err := f.Stdout.Close(); err != nil {
		t.Fatal(err)
	}
	if got := runOutcome(f, supervisor.LeaderExit{}, false); got.Error != "output_unavailable" {
		t.Fatal("an unreadable output descriptor was reported as success")
	}
}

func TestRunReportSumsReportedStepCosts(t *testing.T) {
	unreported := `{"type":"step_finish","part":{"id":"p1","tokens":{"input":100}}}
{"type":"step_finish","part":{"id":"p2","cost":0}}
{"type":"step_finish","part":{"id":"p3","cost":-1}}
{"type":"step_finish","part":{"id":"p4","cost":"0.25"}}
{"type":"text","part":{"id":"p5","messageID":"m1","text":"Output is not billing data","cost":10}}
`
	if got := parseRunReport(strings.NewReader(unreported)); got.spendUSD != 0 || got.text != "Output is not billing data" {
		t.Fatalf("report: %+v", got)
	}
	reported := unreported + `{"type":"step_finish","part":{"id":"p6","cost":0.125}}
{"type":"step_finish","part":{"id":"p7","cost":0.25}}
{"type":"step_finish","part":{"id":"p7","cost":0.25}}
`
	for _, tc := range []struct {
		name, extra string
		want        float64
	}{
		{"reported", "", 0.375},
		{"no part ID", `{"type":"step_finish","part":{"cost":0.25}}`, 0.375},
		{"at ceiling", `{"type":"step_finish","part":{"id":"p8","cost":999999.625}}`, approval.MaxRunSpendUSD},
		{"total above ceiling", `{"type":"step_finish","part":{"id":"p8","cost":1000000}}`, 0},
		{"step above ceiling", `{"type":"step_finish","part":{"id":"p8","cost":1e300}}`, 0},
		{"overflowing sum", `{"type":"step_finish","part":{"id":"p8","cost":1e308}}
{"type":"step_finish","part":{"id":"p9","cost":1e308}}`, 0},
		{"overflowing step", `{"type":"step_finish","part":{"id":"p8","cost":1e309}}
{"type":"step_finish","part":{"id":"p9","cost":0.5}}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := parseRunReport(strings.NewReader(reported + tc.extra))
			if got.spendUSD != tc.want || got.text != "Output is not billing data" {
				t.Fatalf("report: %+v, want spend %g (0 means Not reported) and unchanged text", got, tc.want)
			}
		})
	}
}

func TestRunReportFollowsLastAssistantMessageAndSkipsLongLines(t *testing.T) {
	body := `{"type":"text","part":{"messageID":"m1","id":"p1","text":"Not the report."}}
{"type":"text","part":{"messageID":"m2","id":"p2","text":"Old text"}}
{"type":"text","part":{"messageID":"m2","id":"p2","text":"The answer"}}
{"type":"text","part":{"messageID":"m2","id":"prt_m2_text-0","text":" continued."}}
{"type":"tool_use","part":{"text":"Not an assistant message."}}
` + strings.Repeat("x", maxReportLine+1) + `
{"type":"text","part":{"messageID":"m2","id":"p3","text":"Second paragraph."}}
{"type":"error","error":{"name":"APIError","data":{"message":"The last error."}}}
`
	r := parseRunReport(strings.NewReader(body))
	if r.text != "The answer continued.\n\nSecond paragraph." || r.problem != "The last error." {
		t.Fatalf("report: %+v", r)
	}
	text := "unwanted start" + strings.Repeat("👍", maxReportText) + "wanted end"
	got := capReport(text)
	if utf8.RuneCountInString(got) != maxReportText || !strings.HasPrefix(got, "[Beacon kept") || !strings.HasSuffix(got, "wanted end") {
		t.Fatal("long report did not preserve its end within the scalar limit")
	}
}

func TestRunReportCapturesOnlyAnUnambiguousTopLevelSession(t *testing.T) {
	const id = "ses_dcb1a19a1ffeabcdefghijklmn"
	event := `{"type":"text","sessionID":"` + id + `","part":{"messageID":"m1","id":"p1","text":"Session ` + id + `"}}` + "\n"
	for _, tc := range []struct{ name, stream, want string }{
		{"only top level", `{"type":"step_start","part":{"sessionID":"` + id + `"}}`, ""},
		{"error event", `{"type":"error","sessionID":"` + id + `","error":{"type":"provider.no-route"}}`, id},
		{"repeated", event + event, id},
		{"conflicting", event + strings.ReplaceAll(event, id, "ses_0000000000000123456789ABCD") + event, ""},
		{"invalid", event + `{"type":"error","sessionID":"--auto"}` + "\n" + event, ""},
		{"not a string", event + `{"type":"error","sessionID":123}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := parseRunReport(strings.NewReader(tc.stream))
			if got.sessionID != tc.want || strings.Contains(got.text, id) {
				t.Fatalf("session or report = %+v, want session %q and masked text", got, tc.want)
			}
		})
	}
}

func TestRecoverInterruptedRunContinuation(t *testing.T) {
	const (
		id       = "ses_dcb1a19a1ffeabcdefghijklmn"
		checkout = "vol:1/inode:2"
		event    = `{"type":"step_start","sessionID":"` + id + `"}` + "\n"
	)
	for _, tc := range []struct{ name, output, want string }{
		{"one session", event + event, id},
		{"no top-level session", `{"type":"step_start","part":{"sessionID":"` + id + `"}}`, ""},
		{"conflicting sessions", event + strings.ReplaceAll(event, id, "ses_0000000000000123456789ABCD"), ""},
		{"invalid session", strings.ReplaceAll(event, id, "--auto"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			dir, now := filepath.Join(t.TempDir(), "state"), time.Now().UTC().Truncate(time.Millisecond)
			open := func(at time.Time) *approval.Journal {
				t.Helper()
				j, err := approval.OpenJournal(dir, at, "")
				must(err)
				t.Cleanup(func() { _ = j.Close() })
				return j
			}
			j := open(now)
			p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture",
				Params: approval.Object{"checkout": "repo", "prompt": "fixture", "model": "test/model"}}, approval.PeerLabel{}, now)
			must(err)
			f, err := approval.Freeze(p, approval.Binding{Account: "linux:user:fixture",
				Destination: approval.Object{"checkout_id": checkout, "branch": "main"}}, "")
			must(err)
			must(j.ApproveAll([]approval.Frozen{f}, []byte("fixture-assertion"), nil, now))
			_, err = j.StartAsserted(p.ID, now)
			must(err)
			_, err = j.ClaimRunDispatch(p.ID, 42, now)
			must(err)
			must(j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply"}, now))
			must(j.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerWorking}, now))
			runDir := filepath.Join(dir, "runs", p.RunnerID)
			must(os.MkdirAll(runDir, 0o700))
			output := filepath.Join(runDir, "output")
			must(os.WriteFile(output, []byte(tc.output), 0o600))
			must(os.WriteFile(filepath.Join(runDir, "errors"), nil, 0o600))
			must(j.Close()) // no terminal outcome: simulate an unclean restart

			at := now.Add(time.Second)
			j = open(at)
			must(j.RecoverRuns(at, RecoverRunSession)) // the fixture has no processes to sweep
			v, _, err := j.Get(p.ID, at)
			must(err)
			if v.RunnerState != approval.RunnerClosed || v.RunOutcome.Kind != approval.RunnerFailed || v.RunOutcome.Error != "interrupted" {
				t.Fatalf("recovery did not close the interrupted run: %s %+v", v.RunnerState, v.RunOutcome)
			}
			must(j.Close())
			must(os.Remove(output)) // continuation must use the journal, not the retained output
			j = open(at.Add(time.Second))
			session, model, ended, err := j.RunContinuation(approval.Object{"checkout": "repo", "continue": p.RunnerID}, checkout)
			if tc.want == "" {
				var refused approval.Refusal
				if session != "" || !errors.As(err, &refused) || refused.Code != "continue_no_session" {
					t.Fatalf("want continue_no_session, got %q, %v", session, err)
				}
			} else if err != nil || session != tc.want || model != "test/model" || !ended.Equal(at) {
				t.Fatalf("continuation did not use recovered run: %q %q %v %v", session, model, ended, err)
			}
		})
	}
}
