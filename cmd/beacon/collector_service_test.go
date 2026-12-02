package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/localstate"
)

type fixtureCollectorManager struct {
	*fakePairManager
	alreadyStopped bool
	inspects       int
	changePID      bool
}

func (f *fixtureCollectorManager) inspect(ctx context.Context) serviceJob {
	f.inspects++
	if f.alreadyStopped {
		return serviceJob{stopped: true}
	}
	j := f.fakePairManager.inspect(ctx)
	if f.changePID && f.inspects == 2 {
		j.pid++
	}
	return j
}

func TestCollectorServiceManagement(t *testing.T) {
	for _, tc := range []struct {
		name, answer, wantText                                             string
		terminal, explicit, custom, stopped, mismatch, changed, startFails bool
		checks                                                             bool
		want                                                               []string
	}{
		{name: "declined terminal restart", terminal: true, answer: "n\n", checks: true, wantText: fakePairStart},
		{name: "nonterminal without consent", wantText: fakePairStart},
		{name: "nonterminal opted in", explicit: true, checks: true, wantText: "Beacon is running again.", want: []string{"reserve", "stop", "start", "socket", "socket", "release"}},
		{name: "stopped", explicit: true, stopped: true, checks: true, wantText: "Beacon was left stopped. Start Beacon when ready with:\n  " + fakePairStart},
		{name: "unverified", explicit: true, mismatch: true, checks: true, wantText: "could not verify a running installed service"},
		{name: "different PID on second check", explicit: true, changed: true, checks: true, wantText: "Beacon did not stop it", want: []string{"reserve", "release"}},
		{name: "non-default state", explicit: true, custom: true, wantText: "for this state directory"},
		{name: "failed start", explicit: true, startFails: true, checks: true, wantText: fakePairStart, want: []string{"reserve", "stop", "start", "release"}},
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
			var elapsed time.Duration
			m := &fixtureCollectorManager{fakePairManager: &fakePairManager{t: t, dir: dir, now: &elapsed, mismatch: tc.mismatch}, alreadyStopped: tc.stopped, changePID: tc.changed}
			if tc.startFails {
				m.startErr = errors.New("fixture start failure")
			}
			a, _, stderr := previewCLI()
			a.pairServiceManager, a.pairTerminal = m, func() bool { return tc.terminal }
			a.now = func() time.Time { return signalSetupTime.Add(elapsed) }
			a.sleep = func(_ context.Context, d time.Duration) error { elapsed += d; return nil }
			err = a.restartPairedCollector(t.Context(), dir, bufio.NewReader(strings.NewReader(tc.answer)), tc.explicit)
			text := stderr.String()
			if err != nil {
				text += err.Error()
			}
			if (err != nil) != tc.startFails || (m.inspects > 0) != tc.checks || !strings.Contains(text, tc.wantText) ||
				!slices.Equal(m.log, tc.want) || strings.Contains(text, collectorRestartQuestion) != tc.terminal {
				t.Fatalf("wrong restart behavior %v, inspected %d: %s", m.log, m.inspects, text)
			}
		})
	}
}
