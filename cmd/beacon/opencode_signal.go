package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"debug/macho"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/CrossTerra/beacon/internal/signalmcp"
	"golang.org/x/sys/unix"
)

const openCodeSignalVersion = "2.2.6"

//go:embed opencode_signal.json
var openCodeSignalConfig []byte

//go:embed opencode_signal_guide.md
var openCodeSignalGuide []byte

func (a *app) cmdOpenCodeSignal(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("beacon opencode-signal", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	binding := hostBindingFlag(fs, "binding")
	binary := fs.String("opencode", "", "absolute path to the native OpenCode 2.2.6 executable")
	check := fs.Bool("check", false, "check the offline profile and host connection without opening the TUI")
	ollama := openCodeSignalOllamaFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || !filepath.IsAbs(*binding) || !filepath.IsAbs(*binary) {
		fs.Usage()
		return exitError{2}
	}
	if runtime.GOOS != "darwin" || os.Geteuid() == 0 {
		return errors.New("the OpenCode Signal profile requires a non-root macOS session")
	}
	return a.launchOpenCodeSignal(ctx, "/private/tmp", openCodeSignalOptions{
		binding: *binding, binary: *binary, check: *check, ollamaModel: *ollama,
	})
}

type openCodeSignalOptions struct {
	binding, binary, ollamaModel string
	check                        bool
}

type openCodeSignalProfile struct {
	root, binary, port, password string
	ollamaModel                  string
}

func (p openCodeSignalProfile) work() string   { return filepath.Join(p.root, "work") }
func (p openCodeSignalProfile) socket() string { return filepath.Join(p.root, "mcp.sock") }
func (p openCodeSignalProfile) url() string    { return "http://127.0.0.1:" + p.port }

func (a *app) launchOpenCodeSignal(ctx context.Context, scratch string, opts openCodeSignalOptions) error {
	// A terminal hangup must unwind this launcher, not change other commands' signal handling.
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGHUP)
	defer stop()
	if err := a.runOpenCodeSignal(ctx, scratch, opts); err != nil {
		return err
	}
	if opts.check {
		// A write to closed stdout can terminate the process with SIGPIPE. The
		// private server, host connection and scratch tree must already be gone.
		_, err := fmt.Fprintln(a.stdout, "OpenCode 2.2.6: private Signal MCP connected (offline)")
		return err
	}
	return nil
}

func (a *app) runOpenCodeSignal(ctx context.Context, scratch string, opts openCodeSignalOptions) (err error) {
	if opts.check && opts.ollamaModel != "" {
		return errors.New("--check is offline and does not take --ollama-model")
	}
	if err := sealSignalDescriptors(); err != nil {
		return err
	}
	if !opts.check && !signalTerminal(ctx, a.stdin, a.stdout) {
		return errors.New("use one interactive terminal for stdin and stdout (only offline --check runs without one)")
	}
	binary, err := filepath.EvalSymlinks(opts.binary)
	if err != nil || !nativeOpenCode(binary) {
		return errors.New("use an absolute path to the native OpenCode executable, not a wrapper")
	}
	root, err := os.MkdirTemp(scratch, "beacon-signal-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(root)) }()
	p := openCodeSignalProfile{root: root, binary: binary, password: rand.Text(), ollamaModel: opts.ollamaModel}
	if err := p.prepare(); err != nil {
		return err
	}
	versionCtx, stopVersion := context.WithTimeout(ctx, 5*time.Second)
	version, err := p.command(versionCtx, "", "--version").Output()
	stopVersion()
	if err != nil || strings.TrimSpace(string(version)) != "opencode v"+openCodeSignalVersion {
		return errors.New("the sandbox could not run native OpenCode " + openCodeSignalVersion)
	}

	// serve --stdio still uses HTTP. Pick a fresh IPv4 loopback port and do not
	// fall back to another endpoint if it cannot bind or prove readiness.
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	p.port = strconv.Itoa(probe.Addr().(*net.TCPAddr).Port)
	if err := probe.Close(); err != nil {
		return err
	}
	if p.ollamaModel != "" && p.port == openCodeSignalOllamaPort {
		return errors.New("the private OpenCode port must differ from the Ollama port")
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stopHost, err := p.startHost(ctx, cancel, opts.binding)
	if err != nil {
		return err
	}
	defer stopHost()
	stopServer, err := p.startServer(ctx, cancel)
	if err != nil {
		return err
	}
	defer stopServer()
	if opts.check {
		return nil
	}
	cmd := p.command(ctx, openCodeSignalClient, "--server", p.url())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = a.stdin, a.stdout, a.stdout
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		return fmt.Errorf("private OpenCode terminal: %w", err)
	}
	return nil
}

// Seatbelt does not revoke already-open descriptors. Prevent handles inherited
// by Beacon from reaching any child; descriptors opened by Go are close-on-exec.
func sealSignalDescriptors() error {
	dir, err := os.Open("/dev/fd")
	if err != nil {
		return fmt.Errorf("open descriptor directory for the Signal profile: %w", err)
	}
	defer dir.Close()
	// Only names: stat'ing fdesc entries is neither needed nor supported.
	fds, err := dir.Readdirnames(-1)
	if err != nil {
		return fmt.Errorf("list descriptors for the Signal profile: %w", err)
	}
	for _, name := range fds {
		fd, err := strconv.Atoi(name)
		if err != nil || fd < 3 {
			continue
		}
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil && !errors.Is(err, unix.EBADF) {
			return errors.New("cannot exclude an inherited descriptor from the Signal profile")
		}
	}
	return nil
}

// Do not give the sandbox inherited file or socket handles from redirections.
func signalTerminal(ctx context.Context, stdin io.Reader, stdout io.Writer) bool {
	in, inOK := stdin.(*os.File)
	out, outOK := stdout.(*os.File)
	if !inOK || !outOK {
		return false
	}
	i, errIn := in.Stat()
	o, errOut := out.Stat()
	if errIn != nil || errOut != nil || !os.SameFile(i, o) {
		return false
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/tty", "-s")
	cmd.Stdin, cmd.Env = in, []string{}
	return cmd.Run() == nil
}

func nativeOpenCode(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return false
	}
	f, err := macho.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return f.Type == macho.TypeExec && (runtime.GOARCH == "arm64" && f.Cpu == macho.CpuArm64 ||
		runtime.GOARCH == "amd64" && f.Cpu == macho.CpuAmd64)
}

func (p openCodeSignalProfile) prepare() error {
	config, guide := openCodeSignalConfig, openCodeSignalGuide
	if p.ollamaModel != "" {
		var err error
		config, err = openCodeSignalInferenceConfig(p.ollamaModel)
		if err != nil {
			return err
		}
		guide = []byte(openCodeSignalInferenceGuide)
	}
	for _, dir := range []string{"work", "config/opencode", "run/home", "run/data", "run/state", "run/cache", "run/tmp"} {
		if err := os.MkdirAll(filepath.Join(p.root, dir), 0o700); err != nil {
			return err
		}
	}
	for name, b := range map[string][]byte{
		"opencode.json": config, "signal-guide.md": guide,
		"cli.json": []byte(`{"attention":{"notifications":false,"sound":false},"highlights":false}`),
	} {
		if err := os.WriteFile(filepath.Join(p.root, "config", "opencode", name), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// The listener accepts only one private stdio stand-in. The trusted process
// runs the bound local session host (reader only with inference). Neither its
// binding nor the raw actsocket is passed into the sandbox as a path or descriptor.
func (p openCodeSignalProfile) startHost(ctx context.Context, cancel context.CancelCauseFunc, binding string) (func(), error) {
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: p.socket(), Net: "unix"})
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.AcceptUnix()
		_ = ln.Close() // remove the rendezvous as soon as the peer is connected
		if err != nil {
			return
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		if err := signalmcp.ServeHost(ctx, conn, conn, binding, p.ollamaModel != ""); err != nil {
			cancel(fmt.Errorf("local session host: %w", err))
		} else {
			cancel(errors.New("private Signal MCP connection closed"))
		}
	}()
	return func() {
		cancel(nil)
		_ = ln.Close()
		<-done
	}, nil
}

func (p openCodeSignalProfile) startServer(ctx context.Context, cancel context.CancelCauseFunc) (cleanup func(), err error) {
	cmd := p.command(ctx, openCodeSignalServer, "serve", "--stdio", "--hostname", "127.0.0.1", "--port", p.port)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	// A held stdin pipe also tells --stdio to exit if the launcher dies.
	hold, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	ready, writer, err := os.Pipe()
	if err != nil {
		_ = hold.Close()
		return nil, err
	}
	defer ready.Close()
	cmd.Stdout = writer
	err = cmd.Start()
	_ = writer.Close()
	if err != nil {
		_ = hold.Close()
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cmd.Wait()
		cancel(errors.New("private OpenCode server exited"))
	}()
	stop := func() { cancel(nil); _ = hold.Close(); <-done }
	defer func() {
		if err != nil {
			stop()
		}
	}()
	if err := ready.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return nil, err
	}
	line, err := bufio.NewReaderSize(ready, 512).ReadSlice('\n')
	var endpoint struct{ URL string }
	if err != nil || json.Unmarshal(line, &endpoint) != nil || endpoint.URL != p.url() {
		return nil, errors.New("sandboxed OpenCode did not start its private loopback server")
	}
	if err := p.confirmServer(ctx, cmd.Process.Pid); err != nil {
		return nil, err
	}
	return stop, nil
}

func (p openCodeSignalProfile) confirmServer(ctx context.Context, pid int) error {
	ctx, stop := context.WithTimeout(ctx, 35*time.Second)
	defer stop()
	// Verify authentication, identity and MCP using the same restricted
	// OpenCode client path as the TUI. The Beacon process never opens HTTP here.
	unauth := p
	unauth.password = ""
	var refused *exec.ExitError
	if _, err := unauth.get(ctx, "/api/info"); !errors.As(err, &refused) ||
		!strings.Contains(string(refused.Stderr), "requires a password; set OPENCODE_PASSWORD") {
		return errors.New("OpenCode did not require private server authentication")
	}
	var info struct {
		PID     int
		Version string
	}
	if data, err := p.get(ctx, "/api/info"); err != nil || json.Unmarshal(data, &info) != nil ||
		info.PID != pid || info.Version != openCodeSignalVersion {
		return errors.New("OpenCode did not confirm the authenticated private server")
	}
	for ctx.Err() == nil {
		var mcp struct {
			Location struct{ Directory string }
			Data     []struct {
				Name   string
				Status struct{ Status string }
			}
		}
		if data, err := p.get(ctx, "/api/mcp"); err != nil || json.Unmarshal(data, &mcp) != nil || mcp.Location.Directory != p.work() {
			break
		}
		// The server can report an empty list during initial location boot.
		if len(mcp.Data) != 0 {
			if len(mcp.Data) != 1 || mcp.Data[0].Name != "signal" {
				break
			}
			switch mcp.Data[0].Status.Status {
			case "connected":
				return nil
			case "pending":
			default:
				return errors.New("private OpenCode did not connect to its sole Signal MCP host")
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	return errors.New("private OpenCode did not connect to its sole Signal MCP host")
}

func (p openCodeSignalProfile) get(ctx context.Context, path string) ([]byte, error) {
	return p.command(ctx, openCodeSignalClient, "--server", p.url(), "api", "get", path).Output()
}

// Assign separate capabilities to the server (bind + MCP) and TUI (connect
// only). No system sandbox imports: they can grant additional IPC access.
const openCodeSignalSandbox = `(version 1)
(deny default)
(allow file-read* (literal "/" "/dev/null" "/dev/urandom")
  (subpath (param "root")) (subpath "/usr/share/icu"))
(allow file-read* file-map-executable
  (literal (param "binary")) (subpath "/usr/lib") (subpath "/System/Library")
  (subpath "/System/Cryptexes/OS/System/Library/dyld")
  (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld"))
(allow file-write* (literal "/dev/null") (subpath (string-append (param "root") "/run")))
(allow sysctl-read (sysctl-name-prefix "hw.")
  (sysctl-name "kern.ostype" "kern.osrelease" "kern.osversion" "kern.osproductversion" "kern.hostname"))
(allow signal process-info* (target self))
(allow dynamic-code-generation)
(allow process-exec (literal (param "binary")))
`

const openCodeSignalServer = `
(allow network-bind network-inbound (require-all (local tcp (param "loopback")) (socket-domain AF_INET)))
(allow network-outbound (literal (param "mcp")))
(allow file-read* file-map-executable process-exec (literal "/usr/bin/nc"))
(allow process-fork)
`

const openCodeSignalClient = `
(allow network-outbound (require-all (remote tcp (param "loopback")) (socket-domain AF_INET)))
; Only terminal ioctls on the inherited PTY; no opening other terminals.
(allow file-ioctl (require-all (regex #"^/dev/ttys[0-9]+$")
  (ioctl-command TIOCGETA TIOCSETA TIOCSETAW TIOCSETAF TIOCGWINSZ)))
`

func (p openCodeSignalProfile) command(ctx context.Context, role string, args ...string) *exec.Cmd {
	return p.sandbox(ctx, role, append([]string{p.binary, "--log-level", "none"}, args...)...)
}

func (p openCodeSignalProfile) sandbox(ctx context.Context, role string, argv ...string) *exec.Cmd {
	policy := openCodeSignalSandbox + role
	if role == openCodeSignalServer && p.ollamaModel != "" {
		policy += openCodeSignalInferenceSandbox
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", append([]string{
		"-D", "root=" + p.root, "-D", "binary=" + p.binary, "-D", "mcp=" + p.socket(),
		"-D", "loopback=localhost:" + p.port, "-p", policy,
	}, argv...)...)
	cmd.Dir = p.work()
	cmd.Env = []string{
		"HOME=" + filepath.Join(p.root, "run/home"), "XDG_CONFIG_HOME=" + filepath.Join(p.root, "config"),
		"XDG_DATA_HOME=" + filepath.Join(p.root, "run/data"), "XDG_STATE_HOME=" + filepath.Join(p.root, "run/state"),
		"XDG_CACHE_HOME=" + filepath.Join(p.root, "run/cache"), "TMPDIR=" + filepath.Join(p.root, "run/tmp") + "/",
		"PATH=/usr/bin:/bin", "SHELL=/bin/sh", "TERM=xterm-256color",
		"OPENCODE_DISABLE_PROJECT_CONFIG=1", "OPENCODE_DISABLE_CLAUDE_CODE=1", "OPENCODE_DISABLE_MODELS_FETCH=1",
	}
	if role != "" && p.password != "" {
		cmd.Env = append(cmd.Env, "OPENCODE_PASSWORD="+p.password)
	}
	if role == openCodeSignalServer {
		cmd.Env = append(cmd.Env, "BEACON_SIGNAL_MCP="+p.socket())
	}
	return cmd
}
