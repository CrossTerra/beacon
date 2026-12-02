package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

const fakePairStart = "fixture start beacon"

type fakePairManager struct {
	t                 *testing.T
	now               *time.Duration
	log               []string
	mismatch          bool
	timeout           bool
	dir               string
	probes            int
	started           bool
	stopCalled        bool
	startErr          error
	noSocket          bool
	glitchUntil       time.Duration // inspect is inconclusive until this fake-clock time after pairing begins
	resumeAfterGlitch bool          // the manager brings the job back without a start command
}

func (m *fakePairManager) inspect(context.Context) serviceJob {
	if *m.now < m.glitchUntil {
		return serviceJob{} // A failed or empty inspect: neither stopped nor running.
	}
	if m.resumeAfterGlitch && m.glitchUntil != 0 {
		m.started = true
	}
	if m.started {
		return serviceJob{owned: true, pid: 22}
	}
	if m.stopCalled && !m.timeout && *m.now >= time.Second {
		return serviceJob{stopped: true}
	}
	return serviceJob{owned: !m.mismatch, pid: 21}
}

func (m *fakePairManager) reserve() (func(), error) {
	m.log = append(m.log, "reserve")
	return func() { m.log = append(m.log, "release") }, nil
}

func (m *fakePairManager) stop(context.Context) {
	m.log = append(m.log, "stop")
	m.stopCalled = true
}

func (m *fakePairManager) start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		m.t.Fatalf("restart used a canceled pairing context: %v", err)
	}
	l, err := approval.LockOffline(m.dir)
	must(m.t, err) // Pairing must give up the instance lock before starting the job.
	must(m.t, l.Close())
	m.log = append(m.log, "start")
	if m.startErr != nil {
		return m.startErr
	}
	m.started = true
	return nil
}

func (*fakePairManager) startCommand() string { return fakePairStart }

func (m *fakePairManager) exited(pid int) bool {
	return pid == 21 && !m.timeout && *m.now >= 2*time.Second
}

func (m *fakePairManager) ready(_ context.Context, dir string) bool {
	if !m.started || dir != m.dir {
		m.t.Fatal("probed the wrong service")
	}
	m.log = append(m.log, "socket")
	m.probes++
	return !m.noSocket && m.probes == 2
}

func TestPairServiceLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name, answer, wantText               string
		terminal, explicit, custom, mismatch bool
		decline, timeout, lockTimeout        bool
		interrupt, changed, success          bool
		startFails, noSocket, autoResume     bool
		glitchFor, wantElapsed               time.Duration
		want                                 []string
	}{
		{name: "success", answer: "yes", terminal: true, changed: true, success: true, wantText: "Beacon is running again", want: []string{"reserve", "stop", "pair", "start", "socket", "socket", "release"}},
		{name: "decline person", answer: "no", terminal: true, wantText: "Beacon is running again", want: []string{"reserve", "stop", "pair", "start", "socket", "socket", "release"}},
		{name: "explicit without terminal", answer: "yes", explicit: true, changed: true, success: true, wantText: "Beacon is running again", want: []string{"reserve", "stop", "pair", "start", "socket", "socket", "release"}},
		{name: "decline service stop", terminal: true, decline: true, wantText: "Beacon was not stopped"},
		{name: "interrupted after publication", answer: "yes", terminal: true, interrupt: true, changed: true, wantText: "Beacon was left stopped", want: []string{"reserve", "stop", "pair", "release"}},
		{name: "restart fails", answer: "yes", terminal: true, changed: true, startFails: true, wantText: "could not restart Beacon: fixture manager refused the start. After fixing the problem, start Beacon with:\n  " + fakePairStart, want: []string{"reserve", "stop", "pair", "start", "release"}},
		{name: "inspect glitch before restart", answer: "yes", terminal: true, changed: true, success: true, glitchFor: 2 * time.Second, wantElapsed: 6 * time.Second, wantText: "Beacon is running again", want: []string{"reserve", "stop", "pair", "start", "socket", "socket", "release"}},
		{name: "already running after inspect glitch", answer: "yes", terminal: true, changed: true, success: true, autoResume: true, glitchFor: 2 * time.Second, wantElapsed: 6 * time.Second, wantText: "Beacon is running again", want: []string{"reserve", "stop", "pair", "socket", "socket", "release"}},
		{name: "inspect never conclusive", answer: "yes", terminal: true, changed: true, glitchFor: time.Minute, wantElapsed: 3*time.Second + pairRestartLimit, wantText: "could not confirm whether the Beacon service is stopped or running, so it was not started. If it is stopped, start it with:\n  " + fakePairStart, want: []string{"reserve", "stop", "pair", "release"}},
		{name: "socket never answers", answer: "yes", terminal: true, changed: true, noSocket: true, wantText: "did not answer after the restart. If it is stopped, start it with:\n  " + fakePairStart},
		{name: "stop timeout", terminal: true, timeout: true, wantText: "Pairing did not change any files", want: []string{"reserve", "stop", "release"}},
		{name: "held lock after the process exits", terminal: true, lockTimeout: true, wantText: "instance lock was not released", want: []string{"reserve", "stop", "release"}},
		{name: "mismatched job", terminal: true, mismatch: true, wantText: "stop it with "},
		{name: "custom directory even with flag", custom: true, explicit: true, wantText: "stop it with "},
		{name: "nonterminal without flag", wantText: "stop it with "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := signalApplyFixture(t)
			if tc.custom {
				custom := filepath.Join(t.TempDir(), "custom")
				must(t, os.Rename(dir, custom))
				dir = custom
			}
			dir, err := localstate.Dir(dir, false)
			must(t, err)
			lock, err := approval.LockInstance(dir)
			must(t, err)
			release := func() {
				if lock != nil {
					must(t, approval.CloseInstance(dir, lock))
					lock = nil
				}
			}
			t.Cleanup(release)
			before, err := os.ReadFile(filepath.Join(dir, signalDB))
			must(t, err)
			var elapsed time.Duration
			m := &fakePairManager{t: t, dir: dir, now: &elapsed, mismatch: tc.mismatch, timeout: tc.timeout, noSocket: tc.noSocket, resumeAfterGlitch: tc.autoResume}
			if tc.startFails {
				m.startErr = errors.New("fixture manager refused the start")
			}
			a, _, stderr := previewCLI()
			a.euid = func() int { return 501 }
			a.pairServiceManager, a.pairTerminal = m, func() bool { return tc.terminal }
			a.setupServiceCommand = func(context.Context, string, ...string) ([]byte, error) {
				return nil, errors.New("fixture service is not stopping")
			}
			a.now = func() time.Time { return signalSetupTime.Add(elapsed) }
			a.sleep = func(_ context.Context, d time.Duration) error {
				if d <= 0 {
					t.Fatalf("poll did not advance the fixture clock: %s", d)
				}
				elapsed += d
				if !tc.timeout && !tc.lockTimeout && elapsed >= 3*time.Second {
					release()
				}
				return nil
			}
			f := signalPairingFixture(t, false, false)
			a.transport = func(allowed []string) http.RoundTripper {
				if lock != nil || !m.stopCalled || m.started || elapsed < 3*time.Second {
					t.Fatal("pairing did not wait for the manager, PID and instance lock")
				}
				if !slices.Contains(m.log, "pair") {
					m.log = append(m.log, "pair")
					m.glitchUntil = elapsed + tc.glitchFor
				}
				return f.transportV2(allowed)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.interrupt {
				a.signalApplyBoundary = func(step string) error {
					if step == signalConfigSynced {
						cancel()
						return ctx.Err()
					}
					return nil
				}
			}
			args := []string{"setup", "--pair", "--state-dir", dir}
			input := f.code(checkOrigin) + "\nyes\n" + tc.answer + "\n"
			if tc.explicit {
				args = append(args, "--manage-service")
			} else if tc.terminal {
				input = "yes\n" + input
			}
			a.stdin = strings.NewReader(input)
			if tc.custom || tc.mismatch || !tc.terminal && !tc.explicit {
				a.stdin = pairReplyFunc(func([]byte) (int, error) {
					t.Error("setup read input before acquiring the lock")
					return 0, errors.New("unexpected fixture input read")
				})
			}
			if tc.decline {
				a.stdin = strings.NewReader("\n")
			}
			exit := a.main(ctx, args)
			text := stderr.String()
			want := tc.want
			if tc.noSocket {
				want = append([]string{"reserve", "stop", "pair", "start"}, slices.Repeat([]string{"socket"}, 30)...)
				want = append(want, "release")
			}
			if (exit == 0) != tc.success || !strings.Contains(text, tc.wantText) || !slices.Equal(m.log, want) {
				t.Fatalf("exit=%d steps=%v stderr=%s", exit, m.log, text)
			}
			if tc.wantElapsed != 0 && elapsed != tc.wantElapsed {
				t.Fatalf("elapsed=%s; want %s", elapsed, tc.wantElapsed)
			}
			if got := strings.Count(text, pairServiceQuestion+" [y/N]"); (got == 1) != (tc.terminal && !tc.mismatch) || got > 1 {
				t.Fatalf("unexpected service confirmation count: %d", got)
			}
			if tc.interrupt && !strings.Contains(text, fakePairStart) || (tc.timeout || tc.lockTimeout) &&
				(elapsed != setupStopLimit || f.posts != 0 || !strings.Contains(text, "Wait a minute, then start Beacon with:\n  "+fakePairStart+"\nThen run this again.")) {
				t.Fatalf("missing recovery command or did not stop at deadline: elapsed=%s posts=%d stderr=%s", elapsed, f.posts, text)
			}
			pending, err := localstate.LoadSignalPreparation(dir)
			must(t, err)
			after, err := os.ReadFile(filepath.Join(dir, signalDB))
			must(t, err)
			if (pending != nil) != tc.changed || bytes.Equal(before, after) == (tc.changed && !tc.interrupt) {
				t.Fatal("unexpected preparation or vault change")
			}
		})
	}
}

func TestPairServiceMatchesInstaller(t *testing.T) {
	t.Setenv("HOME", filepath.Join(t.TempDir(), `a & <u> $name% "quote" \`))
	t.Setenv("XDG_CONFIG_HOME", "relative")
	t.Setenv("XDG_STATE_HOME", "relative")
	t.Setenv("BEACON_CONFIG", "")
	for _, platform := range []string{"darwin", "linux"} {
		t.Run(platform, func(t *testing.T) {
			var s installedService
			var text, installerPlatform string
			switch m := newServiceManager(platform, nil).(type) {
			case launchdService:
				s, text, installerPlatform = m.installedService, m.unitText(), "Darwin"
			case systemdService:
				s, text, installerPlatform = m.installedService, m.unitText(), "Linux"
			default:
				t.Fatal("missing platform manager")
			}
			if !strings.EqualFold(platform, installerPlatform) {
				t.Fatalf("incorrect manager for %s", platform)
			}
			// Source the definitions only, then call the pure renderer, never main.
			cmd := exec.CommandContext(t.Context(), "/bin/bash", "-c", `source "$1"; platform=$2 bin=$3 state=$4 config=$5; render_unit`,
				"fixture", "../../scripts/install.sh", installerPlatform, s.bin, s.state, s.config)
			cmd.Env = []string{"PATH=/usr/bin:/bin"}
			body, err := cmd.Output()
			must(t, err)
			if text != string(body) {
				t.Fatalf("unit does not match installer:\n%s\n%s", text, body)
			}
			if platform == "darwin" {
				// launchd.plist(5): StandardErrorPath creation uses the job's Umask.
				// Decimal 63 is 077, so the writable log is created at 0600.
				_, afterKey, hasPath := strings.Cut(string(body), "<key>StandardErrorPath</key><string>")
				path, _, closed := strings.Cut(afterKey, "</string>")
				if !strings.Contains(string(body), fmt.Sprintf("<key>Umask</key><integer>%d</integer>", 0o077)) ||
					!hasPath || !closed || !strings.HasSuffix(path, "/serve.log") {
					t.Fatalf("launchd unit does not create a private service log:\n%s", body)
				}
			}
		})
	}
}

func TestPairServiceInspectAndControl(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("BEACON_CONFIG", "")
	for _, platform := range []string{"darwin", "linux"} {
		t.Run(platform, func(t *testing.T) {
			var calls []string
			var s installedService
			var text, domain string
			var stopped, wrongArgs, dropin bool
			var startReply string
			pid := 50
			run := func(_ context.Context, exe string, args ...string) ([]byte, error) {
				calls = append(calls, exe+" "+strings.Join(args, " "))
				argv := strings.Join(s.args(), "\n")
				if wrongArgs {
					argv = strings.Replace(argv, s.state, "/custom", 1)
				}
				switch {
				case exe == "/bin/launchctl" && args[0] == "print":
					if args[1] == domain {
						return []byte("domain"), nil
					}
					if stopped {
						return []byte(`Could not find service "dev.beacon.serve" in domain`), errors.New("not loaded")
					}
					return fmt.Appendf(nil, "%s {\n\tpath = %s\n\tprogram = %s\n\tstate = running\n\targuments = {\n%s\n\t}\n\tpid = %d\n}\n", args[1], s.unit, s.bin, argv, pid), nil
				case exe == "/bin/launchctl" && args[0] == "print-disabled":
					return []byte("disabled services = {\n}\n"), nil
				case exe == "/usr/bin/systemctl" && args[1] == "show":
					state, mainPID, dropins := "active", pid, ""
					if stopped {
						state, mainPID = "inactive", 0
					}
					if dropin {
						dropins = "/custom/override.conf"
					}
					return fmt.Appendf(nil, "Id=beacon.service\nActiveState=%s\nMainPID=%d\nLoadState=loaded\nFragmentPath=%s\nDropInPaths=%s\nNeedDaemonReload=no\nExecStart={ path=%s ; argv[]=%s ; ignore_errors=no ; start_time=[n/a] ; pid=50 }\n", state, mainPID, s.unit, dropins, s.bin, strings.ReplaceAll(argv, "\n", " ")), nil
				case startReply != "" && (args[0] == "bootstrap" || len(args) > 1 && args[1] == "start"):
					return []byte(startReply), errors.New("private fixture detail")
				default:
					return nil, nil
				}
			}
			m := newServiceManager(platform, run)
			switch p := m.(type) {
			case launchdService:
				s, text, domain = p.installedService, p.unitText(), p.domain
			case systemdService:
				s, text = p.installedService, p.unitText()
			}
			must(t, os.MkdirAll(filepath.Dir(s.unit), 0o700))
			must(t, os.MkdirAll(filepath.Dir(s.bin), 0o700))
			must(t, os.WriteFile(s.unit, []byte(text), 0o600))
			bin := []byte("not an executable")
			must(t, os.WriteFile(s.bin, bin, 0o700))
			must(t, os.WriteFile(filepath.Join(filepath.Dir(s.bin), ".beacon-installed.sha256"), fmt.Appendf(nil, "%x\n", sha256.Sum256(bin)), 0o600))
			ctx := t.Context()
			if j := m.inspect(ctx); !j.owned || j.pid != 50 || j.stopped {
				t.Fatalf("could not identify installer job: %+v", j)
			}
			wrongArgs = true
			if m.inspect(ctx).owned {
				t.Fatal("accepted modified live arguments")
			}
			wrongArgs = false
			if platform == "linux" {
				dropin = true
				if m.inspect(ctx).owned {
					t.Fatal("accepted drop-in")
				}
				dropin = false
			}
			t.Run("reservation and changed job", func(t *testing.T) {
				dir, err := localstate.Dir("", true)
				must(t, err)
				lockPath := filepath.Join(filepath.Dir(s.bin), ".beacon-install.lock")
				must(t, os.Mkdir(lockPath, 0o700))
				a, _, stderr := previewCLI()
				a.pairServiceManager, a.pairTerminal = m, func() bool { return true }
				fallback := func() error { return errors.New("unexpected fallback") }
				a.stdin = strings.NewReader("yes\n")
				p := &pairService{}
				err = p.wrapWait(ctx, a, dir, fallback)()
				if !errors.Is(err, errPairServiceReserve) || !strings.Contains(err.Error(), lockPath) || p.release != nil {
					t.Fatalf("missing reservation failure or lock path: %v", err)
				}
				must(t, os.Remove(lockPath)) // The failed attempt must not release someone else's lock.
				for _, replacement := range []string{"new PID", "changed configuration"} {
					p = &pairService{}
					stderr.Reset()
					a.stdin = pairReplyFunc(func(b []byte) (int, error) {
						if replacement == "new PID" {
							pid++
						} else if platform == "darwin" {
							wrongArgs = true
						} else {
							dropin = true
						}
						return copy(b, "yes\n"), nil
					})
					err := p.wrapWait(ctx, a, dir, fallback)()
					err = p.finish(ctx, a, dir, err)
					if !errors.Is(err, errPairServiceChanged) || !strings.Contains(stderr.String(), pairServiceQuestion) {
						t.Fatalf("stopped the changed service or skipped confirmation: %v", err)
					}
					if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
						t.Fatalf("did not release the install lock: %v", err)
					}
				}
				wrongArgs, dropin = false, false
				for _, call := range calls {
					if strings.Contains(call, " bootout ") || strings.Contains(call, " stop ") {
						t.Fatalf("called stop after failed preflight: %s", call)
					}
				}
			})
			m.stop(ctx)
			stopped = true
			if !m.inspect(ctx).stopped {
				t.Fatal("did not verify stopped")
			}
			must(t, m.start(ctx))
			wantStop, wantStart := "/usr/bin/systemctl --user stop --no-block beacon.service", "/usr/bin/systemctl --user start --no-block beacon.service"
			if platform == "darwin" {
				wantStop, wantStart = "/bin/launchctl bootout "+domain+"/dev.beacon.serve", "/bin/launchctl bootstrap "+domain+" "+s.unit
			}
			if !slices.Contains(calls, wantStop) || calls[len(calls)-1] != wantStart {
				t.Fatalf("wrong service commands: %v", calls)
			}
			startReply = "Failed to connect to bus: No medium found"
			if platform == "darwin" {
				startReply = "Bootstrap failed: 13: Permission denied"
			}
			if err := m.start(ctx); err == nil || !strings.Contains(err.Error(), startReply) || strings.Contains(err.Error(), "private fixture detail") {
				t.Fatalf("missing safe manager diagnostic: %v", err)
			}
			startReply = "private fixture detail\x1b[2J"
			if err := m.start(ctx); err == nil || strings.Contains(err.Error(), "private fixture detail") || strings.Contains(err.Error(), "\x1b") {
				t.Fatalf("unsafe manager diagnostic: %v", err)
			}
			must(t, os.WriteFile(s.bin, []byte("changed binary"), 0o700))
			if err := m.start(ctx); !errors.Is(err, errPairServiceReceipt) || calls[len(calls)-1] == wantStart {
				t.Fatalf("restart accepted a modified binary: %v", err)
			}
			must(t, os.WriteFile(s.bin, bin, 0o700))
			must(t, os.WriteFile(s.unit, []byte(text+"modified"), 0o600))
			if m.start(ctx) == nil {
				t.Fatal("restart accepted a modified unit")
			}
		})
	}
}

type pairReplyFunc func([]byte) (int, error)

func (f pairReplyFunc) Read(b []byte) (int, error) { return f(b) }
