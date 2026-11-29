//go:build darwin

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"golang.org/x/sys/unix"
)

func TestOpenCodeSignalCleanup(t *testing.T) {
	bin, err := os.Executable()
	must(t, err)
	for _, test := range []struct {
		name   string
		hangup bool
	}{{"hangup", true}, {"closed-check-output", false}} {
		t.Run(test.name, func(t *testing.T) {
			root, binding, ordinary := signalScratch(t), signalProfileBinding(t), signalOrdinaryProfile(t)
			// Consume a slot with no proposal socket, so both exits must retain a real durable receipt.
			submit := pilotCall(t, "submit", "propose_agent_run", approval.Object{"prompt": "synthetic", "reason": "fixture"})
			expectPilotReceipt(t, hostSession(t, binding, "", submit)["submit"], approval.Object{"submission": "unknown"})
			receipt := hostReceiptFile(t, binding)

			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, openCodeSignalFixtureArg, root, bin, binding)
			cmd.Dir = ordinary
			cmd.Env = []string{
				"HOME=" + ordinary, "XDG_CONFIG_HOME=" + ordinary + "/config", "XDG_STATE_HOME=" + ordinary + "/state",
				"XDG_DATA_HOME=" + ordinary + "/data", "GORACE=atexit_sleep_ms=0",
			}
			var diagnostic bytes.Buffer
			cmd.Stderr = &diagnostic
			if !test.hangup {
				r, w, err := os.Pipe()
				must(t, err)
				defer w.Close()
				must(t, r.Close()) // real fd 1 with no reader; the success write raises SIGPIPE
				cmd.Stdout = w
			}
			must(t, cmd.Start())
			var waitErr error
			done := make(chan struct{})
			go func() {
				waitErr = cmd.Wait()
				close(done)
			}()
			defer func() { cancel(); <-done }()

			// The stand-in holds readiness pending once its server and MCP connection are live.
			var state string
			var pid int
			untilFixture(t, "private OpenCode fixture server", func() bool {
				select {
				case <-done:
					t.Fatalf("launcher exited before fixture readiness: %v; stderr: %.512s", waitErr, diagnostic.String())
				default:
				}
				files, err := filepath.Glob(filepath.Join(root, "beacon-signal-*", "run", "state", "server.pid"))
				must(t, err)
				if len(files) != 1 {
					return false
				}
				state = filepath.Dir(files[0])
				pid, err = strconv.Atoi(fileText(state, "server.pid"))
				return err == nil && pid > 1
			})
			if test.hangup {
				// Deliver the terminal's signal only to the launcher, not the worker group.
				must(t, cmd.Process.Signal(unix.SIGHUP))
			} else {
				must(t, os.WriteFile(filepath.Join(state, "connected"), nil, 0o600))
			}
			<-done
			err := waitErr
			status := cmd.ProcessState.Sys().(syscall.WaitStatus)
			if test.hangup && status.ExitStatus() != 1 || !test.hangup && status.Signal() != unix.SIGPIPE {
				t.Errorf("unexpected launcher exit: %v; stderr: %s", err, &diagnostic)
			}
			if err := unix.Kill(pid, 0); !errors.Is(err, unix.ESRCH) {
				t.Errorf("private server not reaped: %v", err)
			}
			if !bytes.Equal(receipt, hostReceiptFile(t, binding)) {
				t.Error("launcher changed the durable receipt")
			}
			assertEmptySignalDir(t, root)
		})
	}
}

func TestOpenCodeSignalLaunch(t *testing.T) {
	if i := slices.Index(os.Args, "--"); i >= 0 && len(os.Args) == i+5 && os.Args[i+1] == "terminal-fixture" {
		a := &app{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr}
		must(t, a.launchOpenCodeSignal(t.Context(), os.Args[i+2], openCodeSignalOptions{binary: os.Args[i+3], binding: os.Args[i+4]}))
		return
	}
	binary := os.Getenv("BEACON_TEST_OPENCODE")
	if binary == "" {
		t.Skip("set BEACON_TEST_OPENCODE to an existing native OpenCode 2.2.6 executable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	binary, err := filepath.EvalSymlinks(binary)
	must(t, err)
	ordinary := signalOrdinaryProfile(t)
	t.Chdir(ordinary)
	root, binding := signalScratch(t), signalProfileBinding(t)
	a, out, _ := previewCLI()
	opts := openCodeSignalOptions{binary: binary, binding: binding, check: true}
	must(t, a.launchOpenCodeSignal(ctx, root, opts))
	if !strings.Contains(out.String(), "private Signal MCP connected (offline)") {
		t.Fatalf("missing readiness: %s", out)
	}
	assertEmptySignalDir(t, root)
	if err := a.launchOpenCodeSignal(ctx, root, openCodeSignalOptions{binary: binary, binding: binding}); err == nil {
		t.Fatal("launched TUI with redirected stdin/stdout")
	}
	opts.binary = "/usr/bin/nc"
	if err := a.launchOpenCodeSignal(ctx, root, opts); err == nil {
		t.Fatal("launched with a binary other than OpenCode 2.2.6")
	}
	opts.binary, opts.binding = binary, filepath.Join(root, "missing.json")
	if err := a.launchOpenCodeSignal(ctx, root, opts); err == nil {
		t.Fatal("launched with a missing binding")
	}
	assertEmptySignalDir(t, root)

	// Inspect the effective policy using the same private server as the launcher.
	p := openCodeSignalProfile{root: root, binary: binary, port: signalTestPort(t), password: "fixture-transport-password"}
	must(t, p.prepare())
	assertEmptySignalDir(t, p.work())
	serverCtx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	stopHost, err := p.startHost(serverCtx, stop, binding)
	must(t, err)
	defer stopHost()
	stopServer, err := p.startServer(serverCtx, stop)
	must(t, err)
	defer stopServer()
	checkLoadedSignalProfile(t, ctx, p)
	stopServer()
	stopHost()
	// The preceding check already released the lock (this start used that
	// same binding). The private endpoints must both disappear on exit.
	if _, err := os.Lstat(p.socket()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("MCP socket left behind: %v", err)
	}
	if c, err := net.DialTimeout("tcp4", "127.0.0.1:"+p.port, time.Second); err == nil {
		c.Close()
		t.Fatal("private server left behind")
	}
	checkSignalTerminal(t, ctx, binary, binding)
}

func checkLoadedSignalProfile(t *testing.T, ctx context.Context, p openCodeSignalProfile) {
	t.Helper()
	data, err := p.get(ctx, "/api/agent")
	must(t, err)
	var agents struct {
		Data []struct {
			ID, System  string
			Hidden      bool
			Permissions []struct{ Action, Resource, Effect string }
		}
	}
	must(t, json.Unmarshal(data, &agents))
	var visible []string
	for _, agent := range agents.Data {
		if agent.Hidden {
			continue
		}
		visible = append(visible, agent.ID)
		if agent.System != strings.TrimSpace(string(openCodeSignalGuide)) {
			t.Fatal("OpenCode did not load the local Signal guide")
		}
		for action, want := range map[string]string{
			"signal_what_needs_me": "allow", "signal_propose_agent_run": "allow", "signal_get_run_receipt": "allow",
			"read": "deny", "edit": "deny", "shell": "deny", "subagent": "deny", "skill": "deny",
			"execute": "deny", "webfetch": "deny", "websearch": "deny", "other_mcp_tool": "deny",
		} {
			var effect string
			for _, rule := range agent.Permissions {
				if rule.Resource == "*" && (rule.Action == "*" || rule.Action == action) {
					effect = rule.Effect
				}
			}
			if effect != want {
				t.Errorf("effective permission for %s = %q, want %q", action, effect, want)
			}
		}
	}
	if !slices.Equal(visible, []string{"build"}) {
		t.Fatalf("unexpected visible agents: %v", visible)
	}
	data, err = p.get(ctx, "/api/provider")
	must(t, err)
	var providers struct{ Data []json.RawMessage }
	must(t, json.Unmarshal(data, &providers))
	if len(providers.Data) != 0 {
		t.Fatal("offline profile exposed a provider")
	}
}

func checkSignalTerminal(t *testing.T, ctx context.Context, binary, binding string) {
	t.Helper()
	ctx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	root := signalScratch(t)
	// script supplies the PTY; stty only gives it dimensions when the Go test
	// itself is not attached to a terminal. No prompt is sent to the TUI.
	cmd := exec.CommandContext(ctx, "/usr/bin/script",
		"-q", "/dev/null", "/bin/sh", "-c", `/bin/stty rows 28 cols 100 && exec "$@"`, "fixture",
		os.Args[0], "-test.run=^TestOpenCodeSignalLaunch$", "--", "terminal-fixture", root, binary, binding)
	cmd.Env, cmd.Dir = []string{"TERM=xterm-256color", "TMPDIR=" + root, "GORACE=atexit_sleep_ms=0"}, root
	in, err := cmd.StdinPipe()
	must(t, err)
	out, err := cmd.StdoutPipe()
	must(t, err)
	must(t, cmd.Start())
	defer func() {
		stop()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	}()
	var screen bytes.Buffer
	buf := make([]byte, 4096)
	for screen.Len() < 128*1024 && !bytes.Contains(screen.Bytes(), []byte("Connect a provider")) {
		n, err := out.Read(buf)
		screen.Write(buf[:n])
		if err != nil {
			t.Fatalf("OpenCode TUI did not draw the offline home screen: %s (%v)", &screen, err)
		}
	}
	if !bytes.Contains(screen.Bytes(), []byte("Connect a provider")) {
		t.Fatal("OpenCode TUI did not draw the offline home screen")
	}
	_, err = io.WriteString(in, "\x04") // OpenCode's exit shortcut, not prompt input
	must(t, err)
	_, err = io.Copy(io.Discard, out)
	must(t, err)
	must(t, cmd.Wait())
	assertEmptySignalDir(t, root)
}

func TestOpenCodeSignalBridge(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	p := openCodeSignalProfile{root: signalScratch(t), binary: "/usr/bin/nc", port: "65535"}
	must(t, p.prepare())
	stopHost, err := p.startHost(ctx, stop, signalProfileBinding(t))
	must(t, err)
	defer stopHost()
	cmd := p.sandbox(ctx, openCodeSignalServer, "/usr/bin/nc", "-U", p.socket())
	in, err := cmd.StdinPipe()
	must(t, err)
	out, err := cmd.StdoutPipe()
	must(t, err)
	must(t, cmd.Start())
	defer func() { _ = in.Close(); cancel(); _ = cmd.Wait() }()
	draft := approval.Object{"prompt": "synthetic draft, not sent to a model", "reason": "fixture"}
	_, err = io.WriteString(in, pilotInitialize+hostList+
		pilotCall(t, "read", "what_needs_me", approval.Object{})+pilotCall(t, "submit", "propose_agent_run", draft)+
		pilotCall(t, "receipt", "get_run_receipt", approval.Object{})+pilotCall(t, "retry", "propose_agent_run", draft))
	must(t, err)
	scan := bufio.NewScanner(out)
	var replies strings.Builder
	for range 6 { // initialize, list and four tool calls
		if !scan.Scan() {
			t.Fatalf("bridge closed before replying: %v", scan.Err())
		}
		replies.WriteString(scan.Text() + "\n")
	}
	r := pilotReplies(t, replies.String())
	expectHostCatalog(t, r, "propose_agent_run", "get_run_receipt", "what_needs_me")
	if pilotText(t, r["read"], true) != "attention_unavailable" {
		t.Fatal("missing reader released evidence")
	}
	for _, id := range []string{"submit", "receipt"} {
		expectPilotReceipt(t, r[id], approval.Object{"submission": "unknown"})
	}
	if pilotText(t, r["retry"], true) != "submission_already_attempted; use get_run_receipt" {
		t.Fatal("uncertain submit was retried")
	}
}

func signalProfileBinding(t *testing.T) string {
	t.Helper()
	// An active synthetic pair, no reader and no proposal socket. The host
	// never has credentials for the fake HTTPS origin and never calls it.
	const origin = "https://unused.fixture.test"
	binding := filepath.Join(previewTemp(t), "binding.json")
	writeHostPins(t, binding, hostPins(hostState(t, origin), origin))
	return binding
}

func signalTestPort(t *testing.T) string {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	must(t, l.Close())
	return port
}

func signalScratch(t *testing.T) string {
	t.Helper()
	// Like the launcher, use a short, canonical root. Nesting mcp.sock below the
	// Go test TMPDIR can exceed Darwin's Unix socket path limit.
	dir, err := os.MkdirTemp("/private/tmp", "boc-test-")
	must(t, err)
	t.Cleanup(func() { must(t, os.RemoveAll(dir)) })
	return dir
}

func assertEmptySignalDir(t *testing.T, dir string) {
	t.Helper()
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("expected empty %s: %v %v", dir, files, err)
	}
}

func signalOrdinaryProfile(t *testing.T) string {
	t.Helper()
	root := previewTemp(t)
	files := map[string]string{
		"opencode.json":                 `{"instructions":["ordinary-project-guide.md"]}`,
		"config/opencode/opencode.json": `{"default_agent":"ordinary-fixture"}`,
		"config/opencode/cli.json":      `{"theme":{"name":"ordinary-fixture"}}`,
		"state/opencode/service.json":   `{"url":"http://127.0.0.1:1"}`,
		"data/opencode/opencode.db":     "ordinary-fixture database",
	}
	for name, content := range files {
		file := filepath.Join(root, name)
		must(t, os.MkdirAll(filepath.Dir(file), 0o700))
		must(t, os.WriteFile(file, []byte(content), 0o600))
	}
	for key, val := range map[string]string{
		"HOME": root, "XDG_CONFIG_HOME": root + "/config", "XDG_STATE_HOME": root + "/state", "XDG_DATA_HOME": root + "/data",
		"OPENCODE_CONFIG": root + "/opencode.json", "OPENCODE_CONFIG_CONTENT": `{"default_agent":"ambient-fixture"}`,
		"ANTHROPIC_API_KEY": "not-a-real-key", "SSH_AUTH_SOCK": root + "/unrelated.sock", "OPENCODE_PASSWORD": "ordinary-password",
	} {
		t.Setenv(key, val)
	}
	t.Cleanup(func() {
		seen := 0
		must(t, filepath.WalkDir(root, func(p string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			name, err := filepath.Rel(root, p)
			must(t, err)
			data, err := os.ReadFile(p)
			must(t, err)
			if want, ok := files[name]; !ok || string(data) != want {
				t.Errorf("ordinary profile changed: %s", name)
			}
			seen++
			return nil
		}))
		if seen != len(files) {
			t.Error("ordinary profile lost files")
		}
	})
	return root
}

func TestOpenCodeSignalBoundary(t *testing.T) {
	if i := slices.Index(os.Args, "--"); i >= 0 {
		checkSignalBoundary(t, os.Args[i+1:])
		return
	}
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	bin, err := os.Executable()
	must(t, err)
	bin, err = filepath.EvalSymlinks(bin)
	must(t, err)
	p := openCodeSignalProfile{root: signalScratch(t), binary: bin, password: "fixture-transport-password"}
	must(t, p.prepare())
	ordinary := signalOrdinaryProfile(t)
	hostDir := signalScratch(t)
	for _, file := range []string{"binding.json", "unattended.kdbx", "receipt.json"} {
		must(t, os.WriteFile(filepath.Join(hostDir, file), []byte("outside canary"), 0o600))
	}
	inherited, err := os.Open(filepath.Join(hostDir, "binding.json"))
	must(t, err)
	defer inherited.Close()
	_, err = unix.FcntlInt(inherited.Fd(), unix.F_SETFD, 0)
	must(t, err)
	must(t, sealSignalDescriptors())
	flags, err := unix.FcntlInt(inherited.Fd(), unix.F_GETFD, 0)
	must(t, err)
	if flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("launcher left an inherited binding descriptor available to children")
	}
	rawSocket := filepath.Join(hostDir, "raw.sock")
	listen := func(network, address string) net.Listener {
		l, err := net.Listen(network, address)
		must(t, err)
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	listen("unix", rawSocket)
	listen("unix", p.socket())
	api := listen("tcp4", "127.0.0.1:0").Addr().String()
	_, p.port, err = net.SplitHostPort(api)
	must(t, err)
	ipv6 := listen("tcp6", "[::1]:"+p.port).Addr().String()
	shared := listen("tcp4", "127.0.0.1:0").Addr().String()
	for _, role := range []struct{ name, policy string }{{"server", openCodeSignalServer}, {"terminal", openCodeSignalClient}} {
		t.Run(role.name, func(t *testing.T) {
			cmd := p.sandbox(ctx, role.policy, bin, "-test.run=^TestOpenCodeSignalBoundary$", "--",
				role.name, p.root, ordinary, hostDir, rawSocket, api, ipv6, shared)
			cmd.Env = append(cmd.Env, "GORACE=atexit_sleep_ms=0")
			if data, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("sandbox probe: %v\n%s", err, data)
			}
		})
	}
}

func checkSignalBoundary(t *testing.T, args []string) {
	t.Helper()
	server, root, ordinary, hostDir, rawSocket, api, ipv6, shared := args[0] == "server", args[1], args[2], args[3], args[4], args[5], args[6], args[7]
	deny := func(label string, err error) {
		if !errors.Is(err, os.ErrPermission) {
			t.Errorf("%s should be denied by the kernel: %v", label, err)
		}
	}
	for _, name := range []string{"ANTHROPIC_API_KEY", "SSH_AUTH_SOCK", "OPENCODE_CONFIG", "OPENCODE_CONFIG_CONTENT"} {
		if _, found := os.LookupEnv(name); found {
			t.Errorf("inherited ambient %s", name)
		}
	}
	for _, file := range []string{
		filepath.Join(ordinary, "data/opencode/opencode.db"), filepath.Join(ordinary, "config/opencode/opencode.json"),
		filepath.Join(hostDir, "binding.json"), filepath.Join(hostDir, "unattended.kdbx"), filepath.Join(hostDir, "receipt.json"),
	} {
		_, err := os.ReadFile(file)
		deny("read outside the scratch profile", err)
	}
	deny("link a vault into the scratch profile", os.Link(filepath.Join(hostDir, "unattended.kdbx"), filepath.Join(root, "run/state/linked")))
	deny("write the profile configuration", os.WriteFile(filepath.Join(root, "config/opencode/opencode.json"), nil, 0o600))
	deny("write the empty workspace", os.WriteFile(filepath.Join(root, "work/file"), nil, 0o600))
	deny("execute an unlisted binary", exec.Command("/bin/sh", "-c", "exit 0").Run())
	must(t, os.WriteFile(filepath.Join(root, "run/state/probe"), []byte("private runtime"), 0o600))

	for _, test := range []struct {
		network, addr string
		allow         bool
	}{
		{"unix", rawSocket, false}, {"unix", filepath.Join(root, "mcp.sock"), server},
		{"tcp4", shared, false}, {"tcp6", ipv6, false}, {"tcp4", api, !server},
	} {
		c, err := net.DialTimeout(test.network, test.addr, time.Second)
		if c != nil {
			_ = c.Close()
		}
		if test.allow {
			must(t, err)
		} else {
			deny("connect to an unlisted endpoint", err)
		}
	}
}
