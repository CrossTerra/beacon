package main

import (
	"bytes"
	"context"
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
	t          *testing.T
	now        *time.Duration
	log        []string
	mismatch   bool
	timeout    bool
	dir        string
	probes     int
	started    bool
	stopCalled bool
}

func (m *fakePairManager) inspect(context.Context) serviceJob {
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
	return m.probes == 2
}

func TestPairServiceLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name, answer, wantText               string
		terminal, explicit, custom, mismatch bool
		decline, timeout, lockTimeout        bool
		interrupt, changed, success          bool
		want                                 []string
	}{
		{name: "success", answer: "yes", terminal: true, changed: true, success: true, wantText: "Beacon is running again", want: []string{"reserve", "stop", "pair", "start", "socket", "socket", "release"}},
		{name: "decline person", answer: "no", terminal: true, wantText: "Beacon is running again", want: []string{"reserve", "stop", "pair", "start", "socket", "socket", "release"}},
		{name: "explicit without terminal", answer: "yes", explicit: true, changed: true, success: true, wantText: "Beacon is running again", want: []string{"reserve", "stop", "pair", "start", "socket", "socket", "release"}},
		{name: "decline service stop", terminal: true, decline: true, wantText: "Beacon was not stopped"},
		{name: "interrupted after publication", answer: "yes", terminal: true, interrupt: true, changed: true, wantText: "Beacon was left stopped", want: []string{"reserve", "stop", "pair", "release"}},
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
			m := &fakePairManager{t: t, dir: dir, now: &elapsed, mismatch: tc.mismatch, timeout: tc.timeout}
			a, _, stderr := previewCLI()
			a.euid = func() int { return 501 }
			a.pairServiceManager, a.pairTerminal = m, func() bool { return tc.terminal }
			a.now = func() time.Time { return signalSetupTime.Add(elapsed) }
			a.sleep = func(_ context.Context, d time.Duration) error {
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
			if len(tc.want) == 0 {
				a.stdin = unreadSetupInput{t}
			}
			if tc.decline {
				a.stdin = strings.NewReader("\n")
			}
			exit := a.main(ctx, args)
			text := stderr.String()
			if (exit == 0) != tc.success || !strings.Contains(text, tc.wantText) || !slices.Equal(m.log, tc.want) {
				t.Fatalf("exit=%d steps=%v stderr=%s", exit, m.log, text)
			}
			if got := strings.Count(text, pairServiceQuestion+" [y/N]"); (got == 1) != (tc.terminal && !tc.mismatch) || got > 1 {
				t.Fatalf("unexpected service confirmation count: %d", got)
			}
			if tc.interrupt && !strings.Contains(text, fakePairStart) || (tc.timeout || tc.lockTimeout) && (elapsed != setupStopLimit || f.posts != 0) {
				t.Fatalf("missing recovery command or did not stop at deadline: elapsed=%s posts=%d stderr=%s", elapsed, f.posts, text)
			}
			pending, err := localstate.LoadSignalPreparation(dir)
			must(t, err)
			after, err := os.ReadFile(filepath.Join(dir, signalDB))
			must(t, err)
			if (pending != nil) != tc.changed || bytes.Equal(before, after) == tc.success {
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
					return fmt.Appendf(nil, "%s {\n\tpath = %s\n\tprogram = %s\n\tstate = running\n\targuments = {\n%s\n\t}\n\tpid = 50\n}\n", args[1], s.unit, s.bin, argv), nil
				case exe == "/bin/launchctl" && args[0] == "print-disabled":
					return []byte("disabled services = {\n}\n"), nil
				case exe == "/usr/bin/systemctl" && args[1] == "show":
					state, pid, dropins := "active", 50, ""
					if stopped {
						state, pid = "inactive", 0
					}
					if dropin {
						dropins = "/custom/override.conf"
					}
					return fmt.Appendf(nil, "Id=beacon.service\nActiveState=%s\nMainPID=%d\nLoadState=loaded\nFragmentPath=%s\nDropInPaths=%s\nNeedDaemonReload=no\nExecStart={ path=%s ; argv[]=%s ; ignore_errors=no ; start_time=[n/a] ; pid=50 }\n", state, pid, s.unit, dropins, s.bin, strings.ReplaceAll(argv, "\n", " ")), nil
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
			must(t, os.WriteFile(s.bin, []byte("not an executable"), 0o700))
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
			must(t, os.WriteFile(s.unit, []byte(text+"modified"), 0o600))
			if m.start(ctx) == nil {
				t.Fatal("restart accepted a modified unit")
			}
		})
	}
}
