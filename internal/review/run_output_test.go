package review

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
)

func outputFixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/run-output.jsonl")
	must(t, err)
	return b
}

func textEvent(message, text string) string {
	return fmt.Sprintf(`{"type":"text","timestamp":1700000000000,"part":{"type":"text","messageID":%q,"id":"prt_sample","text":%q}}`+"\n", message, text)
}

func TestParseLatestOutput(t *testing.T) {
	b := outputFixture(t)
	// A complete-looking but not yet newline-terminated record is not a committed line.
	b = append(b, strings.TrimSuffix(textEvent("msg_partial", "partial text"), "\n")...)
	got, step := parseLatestOutput(b)
	if len(got) != 2 || step != "Running tool: bash" {
		t.Fatalf("messages = %+v, step = %q", got, step)
	}
	if got[0].Text != "First assistant message." || got[0].At != time.UnixMilli(1700000002000).UTC() ||
		got[1].Text != "<script>alert(1)</script> https://example.test/output [OpenCode session ID]⟨U+202E⟩ continued. [credential omitted]" ||
		got[1].At != time.UnixMilli(1700000009000).UTC() {
		t.Fatalf("unexpected assistant messages: %+v", got)
	}
}

func TestLatestOutputStep(t *testing.T) {
	const began = `{"type":"step_start"}` + "\n"
	const unknownTool = `{"type":"tool_use","part":{"tool":"privatePluginName","state":{"status":"running"}}}` + "\n"
	const usedTool = `{"type":"tool_use","part":{"tool":"bash","state":{"status":"completed"}}}` + "\n"
	for _, tc := range []struct{ stream, want string }{
		{began, "Running a step"},
		{began + unknownTool, "Running tool"},
		{usedTool, "Last tool: bash"},
		{began + unknownTool + `{"type":"step_finish"}` + "\n", ""},
	} {
		if _, step := parseLatestOutput([]byte(tc.stream)); step != tc.want {
			t.Errorf("step = %q, want %q", step, tc.want)
		}
	}
}

func TestLatestOutputDisplayCaps(t *testing.T) {
	var stream strings.Builder
	for _, s := range []string{"one", "two", "three", "four", "five", "six"} {
		stream.WriteString(textEvent(s, s))
	}
	messages, _ := parseLatestOutput([]byte(stream.String()))
	if len(messages) != 5 || messages[0].Text != "two" || messages[4].Text != "six" {
		t.Fatalf("wrong latest messages: %+v", messages)
	}
	// Expansion by the invisible-controls filter counts toward the aggregate cap.
	older := textEvent("older", strings.Repeat("界", outputTextLimit))
	newer := "newest " + strings.Repeat("\u202e", 100)
	messages, _ = parseLatestOutput([]byte(older + textEvent("newer", newer)))
	if len(messages) != 2 || messages[1].Text != visibleText(newer) ||
		!utf8.ValidString(messages[0].Text) || !strings.HasPrefix(messages[0].Text, "…") ||
		utf8.RuneCountInString(messages[0].Text+messages[1].Text) != outputTextLimit {
		t.Fatal("expected newest text and a UTF-8-safe tail within the shared display cap")
	}
}

func prepareRunOutput(t *testing.T, dir, runner string) string {
	t.Helper()
	path := filepath.Join(dir, "runs", runner)
	must(t, os.MkdirAll(path, 0o700))
	return filepath.Join(path, "output")
}

func TestLatestOutputReadsOnlyTail(t *testing.T) {
	s, j := site(t, false, nil)
	p := proposeRun(t, j, "checkout", start)
	path := prepareRunOutput(t, s.state, p.RunnerID)
	tail := textEvent("suffix", "must not treat the middle of a line as an event") + textEvent("latest", "latest text")
	contents := textEvent("old", "before the tail") + strings.Repeat("!", outputTailBytes) + tail
	// Set the snapshot offset to the start of the JSON embedded inside an invalid line.
	contents += strings.Repeat("!", outputTailBytes-len(tail))
	must(t, os.WriteFile(path, []byte(contents), 0o600))
	got, _, ok := readLatestOutput(s.state, p.RunnerID)
	if !ok || len(got) != 1 || got[0].Text != "latest text" {
		t.Fatalf("tail = %+v, readable = %t", got, ok)
	}
}

func TestLatestOutputRefusesUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"file symlink", "run directory symlink", "runs directory symlink", "hard link", "wide file", "wide directory", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			s, j := site(t, false, nil)
			p := proposeRun(t, j, "checkout", start)
			path := prepareRunOutput(t, s.state, p.RunnerID)
			must(t, os.WriteFile(path, outputFixture(t), 0o600))
			target := filepath.Join(privateTempDir(t), "substitute")
			switch kind {
			case "file symlink", "run directory symlink", "runs directory symlink":
				if kind != "file symlink" {
					path = filepath.Dir(path)
				}
				if kind == "runs directory symlink" {
					path = filepath.Dir(path)
				}
				must(t, os.Rename(path, target))
				must(t, os.Symlink(target, path))
			case "hard link":
				must(t, os.Link(path, target))
			case "wide file":
				must(t, os.Chmod(path, 0o644))
			case "wide directory":
				must(t, os.Chmod(filepath.Dir(path), 0o755))
			case "oversized":
				must(t, os.Truncate(path, approval.MaxRunOutputBytes+1))
			}
			if got, step, ok := readLatestOutput(s.state, p.RunnerID); ok || len(got) != 0 || step != "" {
				t.Fatalf("unsafe file accepted: %+v, step = %q, readable = %t", got, step, ok)
			}
		})
	}
}

func TestLatestOutputProposalDetail(t *testing.T) {
	for _, tailnet := range []bool{false, true} {
		t.Run(fmt.Sprintf("tailnet=%t", tailnet), func(t *testing.T) {
			s, j := site(t, tailnet, nil)
			p := proposeRun(t, j, "checkout", start)
			path := prepareRunOutput(t, s.state, p.RunnerID)
			must(t, os.WriteFile(path, outputFixture(t), 0o600))
			must(t, os.WriteFile(filepath.Join(filepath.Dir(path), "errors"), []byte("private stderr text"), 0o600))
			s.SetActions(Actions{CanStopRun: func(id string) bool { return id == p.ID }})
			url := "/p/" + p.ID
			cookie := signIn(t, s)
			assertOutputOmits(t, getPage(t, s, cookie, url), "Latest output", "First assistant message.", refreshScript)
			startRun(t, j, p, start)
			must(t, j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply"}, start))
			must(t, j.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerWorking}, start))
			unsigned := request(s, s.request(http.MethodGet, url, nil))
			expectStatus(t, unsigned, http.StatusUnauthorized)
			assertOutputOmits(t, unsigned.Body.String(), "Latest output", "First assistant message.", "Running tool: bash")
			if tailnet {
				wrongLogin := s.request(http.MethodGet, url, nil)
				wrongLogin.AddCookie(cookie)
				wrongLogin.Header.Set(tailLogin, "other@example.test")
				refused := request(s, wrongLogin)
				expectStatus(t, refused, http.StatusForbidden)
				assertOutputOmits(t, refused.Body.String(), "Latest output", "First assistant message.", "Running tool: bash")
			}

			other := proposeRun(t, j, "other-checkout", start)
			must(t, os.WriteFile(prepareRunOutput(t, s.state, other.RunnerID), []byte(textEvent("other", "other runner output")), 0o600))
			page := getPage(t, s, cookie, url+"?runner_id="+other.RunnerID)
			assertContains(t, page, "Latest output", "Run state: <strong>Running</strong>")
			assertOutputOmits(t, page, "private ", "mislabelled reasoning", "user prompt", "other runner output",
				"<script>alert(1)</script>", `href="https://example.test/output`, "ses_0123456789abAbcdef12345678", "ghp_FixtureOnly123456")
			assertOutputOmits(t, getPage(t, s, cookie, "/"), "Latest output", "First assistant message.")
			assertOutputOmits(t, getPage(t, s, cookie, url+"/frozen"), "Latest output", "First assistant message.", refreshScript)
			assertOutputOmits(t, page, `http-equiv="refresh"`)
			assertContains(t, page, refreshScript+` data-refresh="run"`, `href="`+url+`">Refresh`, `action="/stop-run"`, "Stop run", "Running tool: bash",
				`<time datetime="2023-11-14T22:13:22Z">`, "First assistant message.",
				"&lt;script&gt;alert(1)&lt;/script&gt; https://example.test/output")

			f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
			must(t, err)
			_, err = f.WriteString(textEvent("final", "New assistant message"))
			must(t, f.Close())
			must(t, err)
			page = getPage(t, s, cookie, url)
			assertContains(t, page, refreshScript+` data-refresh="run"`, "New assistant message")
			assertOutputOmits(t, page, "Running tool: bash")

			must(t, j.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerFinished, Text: "Existing final report"}, start))
			for _, closed := range []bool{false, true} {
				if closed {
					must(t, j.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerClosed}, start))
				}
				page = getPage(t, s, cookie, url)
				assertContains(t, page, "Latest output", "Run state: <strong>Finished</strong>", "Existing final report", "New assistant message")
				assertOutputOmits(t, page, refreshScript, `http-equiv="refresh"`, "Running tool: bash", "private stderr text")
			}
		})
	}
}

func assertOutputOmits(t *testing.T, page string, omitted ...string) {
	t.Helper()
	for _, s := range omitted {
		if strings.Contains(page, s) {
			t.Errorf("page unexpectedly contains %q", s)
		}
	}
}
