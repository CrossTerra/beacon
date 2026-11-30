package main

import (
	"context"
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

type unreadSetupInput struct{ t *testing.T }

func (r unreadSetupInput) Read([]byte) (int, error) {
	r.t.Fatal("setup read input before acquiring the lock")
	return 0, nil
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
			a.setupServiceCommand = func(context.Context, string, ...string) ([]byte, error) {
				probes++
				if runtime.GOOS == "darwin" {
					return []byte(`Could not find service "dev.beacon.serve" in domain for user gui: 501`), errors.New("not loaded")
				}
				return []byte("deactivating\n"), nil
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
					stderr.String() != setupWaitingLine+"beacon: "+errSetupInstanceBusy.Error()+"\n" {
					t.Fatalf("timeout did not refuse before the prompt: exit=%d waited=%s stderr=%s", status, waited, stderr)
				}
			} else if status != 0 || waited != tc.releaseAt || f.posts != 1 || !strings.Contains(out.String(), "All three keys") {
				t.Fatalf("pairing did not finish after release: exit=%d waited=%s stderr=%s", status, waited, stderr)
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
