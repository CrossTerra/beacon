package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const setupWaitingLine = "Waiting for Beacon to finish stopping (up to 60 seconds).\n"
const setupTimeoutLine = "beacon: setup_stop_timeout: the instance lock was not released within 60 seconds; check for a manually started beacon serve, another setup command at its prompt, or a running migration, then retry setup\n"

func stoppingSetupService(context.Context, string, ...string) ([]byte, error) {
	if runtime.GOOS == "darwin" {
		return []byte(`Could not find service "dev.beacon.serve" in domain for user gui: 501`), errors.New("not loaded")
	}
	return []byte("deactivating\n"), nil
}

type unreadSetupInput struct{ t *testing.T }

func (r unreadSetupInput) Read([]byte) (int, error) {
	r.t.Fatal("setup read input before acquiring the lock")
	return 0, nil
}

func TestSetupReleasesLockBeforeServe(t *testing.T) {
	dir := previewTemp(t)
	a, _, stderr := previewCLI()
	if exit := a.main(t.Context(), []string{"setup", "--state-dir", dir, "--origin", "localhost"}); exit != 0 {
		t.Fatalf("setup exited %d: %s", exit, stderr)
	}
	client, stop := startPreview(t, dir)
	previewGET(t, client, approval.LocalOrigin+"/sign-in", 200, nil)
	stop()
}

func TestSetupPairWaitsForTheInstanceLock(t *testing.T) {
	for _, tc := range []struct {
		name      string
		releaseAt time.Duration
	}{
		{name: "released", releaseAt: 3 * time.Second},
		{name: "times out"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := signalApplyFixture(t)
			lock, err := approval.LockInstance(dir)
			must(t, err)
			t.Cleanup(func() { approval.CloseInstance(dir, lock) })
			a, out, stderr := previewCLI()
			a.euid = func() int { return 501 }
			probes := 0
			a.setupServiceCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				probes++
				return stoppingSetupService(ctx, name, args...)
			}
			var waited time.Duration
			a.now = func() time.Time { return signalSetupTime.Add(waited) }
			a.stdin = unreadSetupInput{t}
			f := signalPairingFixture(t, false, false)
			a.transport = f.transportV2
			a.sleep = func(_ context.Context, d time.Duration) error {
				if stderr.String() != setupWaitingLine || out.Len() != 0 || f.posts != 0 {
					t.Fatal("setup did not wait quietly before the prompt or exchange")
				}
				waited += d
				if waited > setupStopLimit {
					t.Fatal("wait exceeded the deadline")
				}
				if tc.releaseAt != 0 && waited == tc.releaseAt {
					must(t, approval.CloseInstance(dir, lock))
					lock = nil
					a.stdin = strings.NewReader(f.code(checkOrigin) + "\nyes\nyes\n")
				}
				return nil
			}
			status := a.main(t.Context(), []string{"setup", "--pair", "--state-dir", dir})
			if probes != 1 || strings.Count(stderr.String(), setupWaitingLine) != 1 {
				t.Fatal("expected one service probe and one waiting line")
			}
			if tc.releaseAt == 0 {
				if status == 0 || waited != setupStopLimit || out.Len() != 0 || f.posts != 0 ||
					stderr.String() != setupWaitingLine+setupTimeoutLine {
					t.Fatalf("timeout did not refuse before the prompt: exit=%d waited=%s stderr=%s", status, waited, stderr)
				}
			} else if status != 0 || waited != tc.releaseAt || f.posts != 1 || !strings.Contains(out.String(), "All three keys") {
				t.Fatalf("pairing did not finish after release: exit=%d waited=%s stderr=%s", status, waited, stderr)
			}
		})
	}
}

func TestSetupPairCancellation(t *testing.T) {
	for _, phase := range []string{"service probe", "sleep"} {
		t.Run(phase, func(t *testing.T) {
			dir, _ := signalApplyFixture(t)
			held, err := approval.LockInstance(dir)
			must(t, err)
			defer func() { approval.CloseInstance(dir, held) }()
			a, out, stderr := previewCLI()
			a.euid = func() int { return 501 }
			a.stdin = unreadSetupInput{t}
			f := signalPairingFixture(t, false, false)
			a.transport = f.transportV2
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			probed, slept := false, false
			a.setupServiceCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				probed = true
				if phase == "service probe" {
					cancel()
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return stoppingSetupService(ctx, name, args...)
			}
			a.sleep = func(context.Context, time.Duration) error {
				slept = true
				// If setup retries after cancellation it could now acquire and prompt.
				must(t, approval.CloseInstance(dir, held))
				held = nil
				return context.Canceled
			}
			want := "beacon: context canceled\n"
			if phase == "sleep" {
				want = setupWaitingLine + want
			}
			if exit := a.main(ctx, []string{"setup", "--pair", "--state-dir", dir}); exit == 0 || out.Len() != 0 || f.posts != 0 ||
				!probed || slept != (phase == "sleep") || stderr.String() != want {
				t.Fatalf("setup did not stop on cancellation of %s: exit=%d stderr=%s", phase, exit, stderr)
			}
			must(t, approval.CloseInstance(dir, held))
			held = nil
			lock, err := approval.LockInstance(dir)
			must(t, err)
			must(t, approval.CloseInstance(dir, lock))
		})
	}
}

func TestSetupReissueSamplesClockAfterWaiting(t *testing.T) {
	dir, _ := signalApplyFixture(t)
	a, out, stderr := previewCLI()
	a.euid = func() int { return 501 }
	a.setupServiceCommand = stoppingSetupService
	held, err := approval.LockInstance(dir)
	must(t, err)
	defer func() { approval.CloseInstance(dir, held) }()
	now := signalSetupTime
	a.now = func() time.Time { return now }
	a.sleep = func(context.Context, time.Duration) error {
		now = signalSetupTime.Add(30 * time.Second)
		err := approval.CloseInstance(dir, held)
		held = nil
		return err
	}
	if exit := a.main(t.Context(), []string{"setup", "--reissue-code", "--state-dir", dir}); exit != 0 || out.Len() == 0 {
		t.Fatalf("reissue failed after waiting: exit=%d stderr=%s", exit, stderr)
	}
	var code struct {
		IssuedAt time.Time `json:"issued_at"`
		Expires  time.Time `json:"expires"`
	}
	must(t, json.Unmarshal(readSignalFixture(t, dir, "setup-code.json"), &code))
	if now.Equal(signalSetupTime) || !code.IssuedAt.Equal(now) || !code.Expires.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("reissue used the wrong clock: issued=%s expires=%s want issue at %s", code.IssuedAt, code.Expires, now)
	}
}

func TestSetupRefusesArchivePublishedWhileWaiting(t *testing.T) {
	for _, mode := range []string{"--origin=localhost", "--signal"} {
		t.Run(mode, func(t *testing.T) {
			dir, _ := signalApplyFixture(t)
			journal := filepath.Join(dir, "journal.log")
			if mode == "--origin=localhost" {
				// A refused setup must not even create a journal against the stale floor.
				must(t, os.Remove(journal))
			}
			held, err := approval.LockInstance(dir)
			must(t, err)
			defer func() { approval.CloseInstance(dir, held) }()
			a, out, stderr := previewCLI()
			a.euid = func() int { return 501 }
			a.stdin = unreadSetupInput{t}
			a.setupServiceCommand = stoppingSetupService
			a.sleep = func(context.Context, time.Duration) error {
				archive := filepath.Join(dir, "swift-archive")
				must(t, os.Mkdir(archive, 0o700))
				snapshot := []byte("archived Swift journal fixture")
				must(t, os.WriteFile(filepath.Join(archive, "journal.sqlite"), snapshot, 0o600))
				metadata := fmt.Sprintf(`{"journal":"jrn_01m6a6ft00e40r2081040g2081","snapshot_sha256":"%x"}`, sha256.Sum256(snapshot))
				must(t, os.WriteFile(filepath.Join(archive, "migration.json"), []byte(metadata), 0o600))
				err := approval.CloseInstance(dir, held)
				held = nil
				return err
			}
			want := setupWaitingLine + "beacon: the Swift archive changed during setup; leave the service stopped and retry setup\n"
			if exit := a.main(t.Context(), []string{"setup", mode, "--state-dir", dir}); exit == 0 || out.Len() != 0 || stderr.String() != want {
				t.Fatalf("setup did not refuse the changed archive: exit=%d stderr=%s", exit, stderr)
			}
			if mode == "--origin=localhost" {
				if _, err := os.Stat(journal); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("setup created a journal before rechecking the archive: %v", err)
				}
			}
		})
	}
}

func TestSetupRefusesRunningServiceWithoutWaiting(t *testing.T) {
	dir, _ := signalApplyFixture(t)
	lock, err := approval.LockInstance(dir)
	must(t, err)
	defer approval.CloseInstance(dir, lock)
	for _, mode := range [][]string{
		{"--pair"}, {"--signal"}, {"--reissue-code"}, {"apply-signal", "--signal-origin", checkOrigin, "--person", "@fixture"},
		{"--origin", "localhost"}, {}, {"--check-stopped"},
	} {
		t.Run(strings.Join(mode, " "), func(t *testing.T) {
			a, out, stderr := previewCLI()
			a.euid = func() int { return 501 }
			a.stdin = unreadSetupInput{t}
			probes := 0
			a.setupServiceCommand = func(context.Context, string, ...string) ([]byte, error) {
				probes++
				return []byte("active\n"), nil // successful launchctl print also means loaded
			}
			a.sleep = func(context.Context, time.Duration) error {
				t.Fatal("setup waited on a running service")
				return nil
			}
			args := append(append([]string{"setup"}, mode...), "--state-dir", dir)
			wantProbes, wantErr := 1, errSetupInstanceBusy
			if len(mode) == 1 && mode[0] == "--check-stopped" {
				wantProbes, wantErr = 0, approval.ErrLocked
			}
			if status := a.main(t.Context(), args); status == 0 || probes != wantProbes || out.Len() != 0 ||
				stderr.String() != "beacon: "+wantErr.Error()+"\n" {
				t.Fatalf("unexpected result: exit=%d probes=%d stderr=%s", status, probes, stderr)
			}
		})
	}
}

func TestSetupServiceStopping(t *testing.T) {
	inspectFailed := errors.New("manager inspection failed")
	for _, tc := range []struct {
		name, platform, reply string
		err                   error
		want                  bool
	}{
		{"unloaded", "darwin", `Could not find service "dev.beacon.serve" in domain for user gui: 501`, inspectFailed, true},
		{"loaded", "darwin", "state = running", nil, false},
		{"missing domain", "darwin", "Could not find domain", inspectFailed, false},
		{"deactivating", "linux", "deactivating\n", nil, true},
		{"inactive", "linux", "inactive\n", nil, false},
		{"disconnected", "linux", "deactivating\n", inspectFailed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _, _ := previewCLI()
			a.setupServiceCommand = func(_ context.Context, name string, args ...string) ([]byte, error) {
				want := fmt.Sprintf("/bin/launchctl print gui/%d/dev.beacon.serve", os.Getuid())
				if tc.platform == "linux" {
					want = "systemctl --user show --property=ActiveState --value beacon.service"
				}
				if got := name + " " + strings.Join(args, " "); got != want {
					t.Fatalf("manager query %q; want %q", got, want)
				}
				return []byte(tc.reply), tc.err
			}
			if got := a.setupServiceStopping(t.Context(), tc.platform); got != tc.want {
				t.Fatalf("stopping = %v; want %v", got, tc.want)
			}
		})
	}
}

func TestSetupStopCommandsMatchInstallDocs(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "install.md"))
	must(t, err)
	_, controls, found := strings.Cut(string(doc), "\n### Service controls\n")
	if !found {
		t.Fatal("install.md is missing Service controls")
	}
	controls, _, _ = strings.Cut(controls, "\n##")
	for platform, pattern := range map[string]string{
		"darwin": `(?m)^(launchctl bootout .+)$`,
		"linux":  "`(systemctl --user stop [^`]+)`",
	} {
		matches := regexp.MustCompile(pattern).FindAllStringSubmatch(controls, -1)
		if len(matches) != 1 || matches[0][1] != setupStopCommand(platform) {
			t.Errorf("install.md does not document the %s stop command %q", platform, setupStopCommand(platform))
		}
	}
}
