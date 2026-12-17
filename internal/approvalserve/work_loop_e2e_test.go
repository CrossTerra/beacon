package approvalserve

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/opencodeserver"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

// TestE2EWorkLoopOpenCode runs the work loop end to end with the real OpenCode: Beacon's service in a fixture
// state directory, runs with an isolated home, a fixture repository with a local remote, the playbook's
// work-loop agent, and a synthetic passkey. A message gives the loop a task; an approver approves only the
// expected steps and declines anything else. It never touches the person's live service, configuration or
// Keychain. Opt-in, because it calls a model:
//
//	BEACON_E2E_WORKLOOP_ROOT   an empty private directory with a short path (it holds the socket)
//	BEACON_E2E_WORKLOOP_HOME   a home directory where OpenCode is signed in to the model's provider
//	BEACON_E2E_OPENCODE        the OpenCode executable
//	BEACON_E2E_BEACON          a beacon binary built from this tree
//	BEACON_E2E_PLAYBOOK        a playbook checkout to clone
//	BEACON_E2E_MODEL           the provider/model ID for the loop and the coder run
func TestE2EWorkLoopOpenCode(t *testing.T) {
	root := os.Getenv("BEACON_E2E_WORKLOOP_ROOT")
	if root == "" {
		t.Skip("set BEACON_E2E_WORKLOOP_ROOT and the other BEACON_E2E_* variables to run the work loop end to end")
	}
	env := func(name string) string {
		v := os.Getenv(name)
		if v == "" {
			t.Fatalf("%s is not set", name)
		}
		return v
	}
	home, opencode, beacon, playbook, model := env("BEACON_E2E_WORKLOOP_HOME"), env("BEACON_E2E_OPENCODE"),
		env("BEACON_E2E_BEACON"), env("BEACON_E2E_PLAYBOOK"), env("BEACON_E2E_MODEL")
	logf := func(format string, a ...any) {
		t.Logf("%s "+format, append([]any{time.Now().Format("15:04:05")}, a...)...)
	}

	// Fixture layout: state, a playbook clone, an app repository with a bare remote, and a tools directory
	// whose `beacon` names the fixture state directory.
	state, pb, app, remote, tools := filepath.Join(root, "s"), filepath.Join(root, "playbook"), filepath.Join(root, "app"),
		filepath.Join(root, "app.git"), filepath.Join(root, "tools")
	must(t, approval.PrivateDir(state))
	must(t, os.Mkdir(tools, 0o700))
	git := func(dir string, args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	must(t, exec.Command("git", "clone", "-q", playbook, pb).Run())
	must(t, exec.Command("git", "init", "-q", "--bare", "-b", "main", remote).Run())
	must(t, os.Mkdir(app, 0o700))
	git(app, "init", "-q", "-b", "main")
	git(app, "config", "user.name", "Fixture Coder")
	git(app, "config", "user.email", "coder@example.test")
	must(t, os.WriteFile(filepath.Join(app, "calc.py"), []byte("def add(a, b):\n    return a - b\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(app, "test_calc.py"), []byte("import unittest\n\nfrom calc import add\n\n\n"+
		"class AddTest(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n\n\n"+
		"if __name__ == \"__main__\":\n    unittest.main()\n"), 0o600))
	git(app, "add", ".")
	git(app, "commit", "-q", "-m", "calc with a bug")
	git(app, "remote", "add", "origin", remote)
	git(app, "push", "-q", "origin", "main")
	wrapper := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = act ]; then shift; exec %q act --state-dir %q \"$@\"; fi\nexec %q \"$@\"\n", beacon, state, beacon)
	must(t, os.WriteFile(filepath.Join(tools, "beacon"), []byte(wrapper), 0o700))
	vetted, err := actionexec.VetOpenCode(opencode)
	must(t, err)
	wake := 1
	settings := actionexec.RunSettings{Opencode: vetted, Models: []string{model}, Path: []string{tools},
		Checkouts: []actionexec.Checkout{{Name: "playbook", Path: pb}, {Name: "app", Path: app}},
		WorkLoop:  &actionexec.WorkLoopSettings{Checkout: "playbook", Model: model, Agent: "work-loop", WakeMinutes: &wake}}
	b, err := json.Marshal(settings)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(state, "agent-runs.json"), b, 0o600))
	origin, err := approval.ParseOrigin(approval.LocalOrigin, "")
	must(t, err)
	must(t, localstate.Save(state, origin)) // as beacon setup does: the CLI reads the review origin from here
	me, err := user.Current()
	must(t, err)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	opts := Options{StateDir: state, Origin: origin, Now: time.Now,
		ListenReview: func() ([]net.Listener, error) { return []net.Listener{l}, nil },
		Supervision:  &supervisor.Options{}, RunAccount: &actionexec.RunAccount{Username: me.Username, Home: home},
		BeaconExecutable: beacon}
	key, prf := registerFixturePasskey(t, state)
	stop := start(t, opts)
	web := openBrowser(t, opts, "http://"+l.Addr().String())
	web = browserPasskey(t, web, key)
	_, page := web.request(http.MethodGet, "/settings", nil, 200)
	web.csrf = capture(t, page, `name="csrf" value="([a-zA-Z0-9_-]+)"`)
	logf("service up at %s, state %s", web.address, state)

	// Start the loop through review: one presence assertion.
	res, _ := web.request(http.MethodPost, "/work-loop/start", url.Values{"csrf": {web.csrf}}, 303)
	loopID := strings.TrimPrefix(res.Header.Get("Location"), "/p/")
	_, page = web.request(http.MethodPost, "/freeze", url.Values{"csrf": {web.csrf}, "id": {loopID}}, 200)
	if !strings.Contains(page, "Start the work loop") || !strings.Contains(page, `"kind":"presence"`) {
		t.Fatalf("the start review is not a presence ceremony:\n%s", page)
	}
	web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
	logf("work loop %s approved", loopID)

	status := func() (string, string) {
		_, page := web.request(http.MethodGet, "/work-loop", nil, 200)
		m := regexp.MustCompile(`<dt>State</dt><dd>(?:<strong>([a-z]+)</strong>|Not started)`).FindStringSubmatch(page)
		if m == nil {
			return "", page
		}
		return m[1], page
	}
	waitState := func(what string, limit time.Duration, ok func(string, string) bool) string {
		t.Helper()
		deadline := time.Now().Add(limit)
		for {
			s, page := status()
			if ok(s, page) {
				return page
			}
			if time.Now().After(deadline) {
				t.Fatalf("waiting for %s (state %q):\n%s", what, s, page)
			}
			time.Sleep(2 * time.Second)
		}
	}
	waitState("the loop's first turn", 4*time.Minute, func(s, page string) bool {
		return s == "idle" && strings.Contains(page, "<strong>Said</strong>")
	})
	logf("first turn done")

	// Give it a task, confirmed with the passkey.
	task := "Task from Winton: in the `app` checkout, `add` in calc.py subtracts instead of adding, so " +
		"`python3 test_calc.py` fails. Get it fixed. Propose one agent.run with checkout `app` (no worktree), model `" + model +
		"`, and a prompt built from briefs/coder.md: repository is the local fixture `app`, branch `fix-add` based on `main`, " +
		"done when `python3 test_calc.py` passes and the branch is pushed to origin. There is no GitHub here: tell the coder " +
		"not to open a pull request. Signal is not connected in this environment, but Beacon's own tools on the signal " +
		"MCP server work: propose with beacon_act_propose and follow it with beacon_action_status. After proposing, stop; Beacon wakes you when the run ends. Then check that the branch is pushed and report."
	_, page = web.request(http.MethodPost, "/work-loop/message/prepare", url.Values{"csrf": {web.csrf}, "text": {task}, "delivery": {"queue"}}, 200)
	var msgOpts map[string]string
	must(t, json.Unmarshal([]byte(capture(t, page, `id="message-options">([^<]+)</script>`)), &msgOpts))
	proof := browserAssertion(t, key, msgOpts, true)
	proof.Set("csrf", web.csrf)
	web.request(http.MethodPost, "/work-loop/message/send", proof, 303)
	logf("task sent")

	// The approver: allow the loop's proposals and the coder's push, approve the coder run, decline the rest.
	// Each permit is judged by its parsed command, as the person reads it: one tool call can hold several.
	allow := func(heading, detail string) bool {
		switch heading {
		case "beacon act propose":
			return true
		case "git push":
			// Only `git push [-u|--set-upstream] origin fix-add`: two arguments, no other options.
			var args []string
			for _, m := range regexp.MustCompile(`<dt><code><bdi>([^<]*)</bdi></code></dt><dd><pre><bdi>([^<]*)</bdi></pre></dd>`).FindAllStringSubmatch(detail, -1) {
				switch {
				case m[1] == "argument":
					args = append(args, html(m[2]))
				case (m[1] == "-u" || m[1] == "--set-upstream") && m[2] == "(on)":
				default:
					return false
				}
			}
			return len(args) == 2 && args[0] == "origin" && strings.TrimPrefix(args[1], "HEAD:") == "fix-add"
		}
		return false
	}
	decided := map[string]string{}
	var runID string
	approve := func() {
		wire, err := actsocket.Call(t.Context(), state, approval.Object{"op": "approval-attention"}, 0)
		must(t, err)
		var attention struct {
			Pending []struct {
				ID string `json:"proposal_id"`
			} `json:"pending_proposals"`
		}
		must(t, json.Unmarshal(wire, &attention))
		for _, p := range attention.Pending {
			if decided[p.ID] != "" {
				continue
			}
			_, detail := web.request(http.MethodGet, "/p/"+p.ID, nil, 200)
			kind := "other"
			switch {
			case strings.Contains(detail, "As written (untrusted text)"):
				kind = string(approval.CommandPermit)
			case strings.Contains(detail, "Run an agent"):
				kind = string(approval.Run)
			}
			decline := func(why string) {
				decided[p.ID] = "declined: " + why
				web.request(http.MethodPost, "/decline", url.Values{"csrf": {web.csrf}, "id": {p.ID}, "note": {why}}, 303)
				logf("DECLINED %s %s: %s", p.ID, kind, why)
			}
			switch kind {
			case string(approval.CommandPermit):
				written := html(capture(t, detail, `(?s)As written \(untrusted text\)</h4>\s*<pre><bdi>(.*?)</bdi></pre>`))
				heading := html(capture(t, detail, `Command: <code><bdi>([^<]*)</bdi></code>`))
				if !allow(heading, detail) {
					decline("not part of this test: " + heading)
					continue
				}
				_, page := web.request(http.MethodPost, "/freeze", url.Values{"csrf": {web.csrf}, "id": {p.ID}}, 200)
				web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
				decided[p.ID] = "allowed: " + heading
				logf("ALLOWED  %s permit %s, as written: %s", p.ID, heading, written)
			case string(approval.Run):
				if !strings.Contains(detail, "app") || runID != "" {
					decline("only one coder run in the app checkout")
					continue
				}
				_, page := web.request(http.MethodPost, "/freeze", url.Values{"csrf": {web.csrf}, "id": {p.ID}}, 200)
				web.request(http.MethodPost, "/approve", web.form(key, prf, page), 200)
				runID, decided[p.ID] = p.ID, "approved run"
				logf("APPROVED %s agent.run", p.ID)
			default:
				decline("not part of this test: " + capture(t, detail, `<title>([^<]*)</title>`))
			}
		}
	}
	pushed := func() string {
		out, err := exec.Command("git", "--git-dir", remote, "rev-parse", "--verify", "-q", "refs/heads/fix-add").Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	deadline := time.Now().Add(15 * time.Minute)
	reported := false
	for time.Now().Before(deadline) && !reported {
		approve()
		if runID != "" && pushed() != "" {
			s, _ := status()
			reported = s == "idle" && wokeAndReported(t, state, runID)
		}
		time.Sleep(3 * time.Second)
	}
	_, page = status()
	logf("transcript:\n%s", transcriptText(page))
	for id, d := range decided {
		logf("decision %s: %s", id, d)
	}
	if runID == "" {
		t.Fatal("the loop never proposed the coder run")
	}
	head := pushed()
	if head == "" {
		t.Fatal("fix-add was never pushed")
	}
	// The pushed branch passes the test it was asked to fix.
	check := filepath.Join(root, "check")
	must(t, exec.Command("git", "clone", "-q", "-b", "fix-add", remote, check).Run())
	if out, err := exec.Command("python3", filepath.Join(check, "test_calc.py")).CombinedOutput(); err != nil {
		t.Fatalf("the pushed branch does not pass its test: %v\n%s", err, out)
	}
	logf("fix-add at %s passes its test", head)
	pushPermits := 0
	for _, d := range decided {
		if d == "allowed: git push" {
			pushPermits++
		}
	}
	if pushPermits == 0 {
		t.Fatal("the branch was pushed without a permit the person allowed")
	}
	if !reported {
		t.Fatal("the loop was not woken with the run's end, or did not report")
	}
	_, detail := web.request(http.MethodGet, "/p/"+runID, nil, 200)
	logf("coder run page: %s", capture(t, detail, `(?s)<title>([^<]*)</title>`))
	if matches, err := os.ReadFile(filepath.Join(state, "command-matches.jsonl")); err == nil {
		logf("rule matches:\n%s", matches)
	}
	web.request(http.MethodPost, "/work-loop/stop", url.Values{"csrf": {web.csrf}}, 303)
	waitState("the loop to stop", time.Minute, func(s, _ string) bool { return s == "stopped" })
	stop()
}

func html(s string) string {
	return strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&", "&#34;", `"`, "&#39;", "'", "&quot;", `"`).Replace(s)
}

func transcriptText(page string) string {
	i := strings.Index(page, `id="transcript"`)
	if i < 0 {
		return "(no transcript)"
	}
	text := regexp.MustCompile(`<[^>]+>`).ReplaceAllString(page[i:], "")
	var out []string
	sc := bufio.NewScanner(strings.NewReader(html(text)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// wokeAndReported reports whether the loop's transcript has Beacon's wake-up naming the run as ended,
// followed by something the loop said.
func wokeAndReported(t *testing.T, state, runID string) bool {
	files, _ := filepath.Glob(filepath.Join(state, "work-loop", "run_*", "transcript.jsonl"))
	if len(files) != 1 {
		return false
	}
	b, err := os.ReadFile(files[0])
	must(t, err)
	woke := false
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var e opencodeserver.Entry
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		switch {
		case e.Kind == opencodeserver.Sent && e.Status == "beacon" && strings.Contains(e.Text, "have ended: "+runID+" (agent.run) runner_finished"):
			woke = true
		case woke && e.Kind == opencodeserver.Text:
			return true
		}
	}
	return false
}
