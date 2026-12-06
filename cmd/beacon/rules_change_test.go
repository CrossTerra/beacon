package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/approvalserve"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/supervisor"
	"github.com/CrossTerra/beacon/internal/vault"
)

const initialRules = "rules: []\n"

func pairedRulesFixture(t *testing.T) (string, localstate.SignalPreparation, *config.Config) {
	t.Helper()
	dir, _ := pairedServicePilot(t)
	short := filepath.Join(previewTemp(t), "state")
	must(t, os.Rename(dir, short))
	dir = short
	dir, prep, err := pairedCollectorPrep(dir)
	must(t, err)
	c := prep.NewPairedCollector(dir)
	c.Mode, c.Poll = config.Send, config.Duration(time.Second)
	must(t, approval.PrivateDir(filepath.Dir(c.Path)))
	must(t, approval.PrivateDir(c.StatePath()))
	return dir, *prep, c
}

func writeRulesFixture(t *testing.T, dir string, p localstate.SignalPreparation, c *config.Config, text string) {
	t.Helper()
	lock, err := localstate.LockCollectorSetup(dir)
	must(t, err)
	defer lock.Close()
	must(t, localstate.WritePairedCollector(dir, p, c, []byte(text)))
}

func writeSealFixture(t *testing.T, dir string, p localstate.SignalPreparation, c config.Config) {
	t.Helper()
	body, err := c.Marshal()
	must(t, err)
	mac, err := vault.CollectorConfigSeal(dir, p.Pair(), p.Handle, p.Journal, body)
	must(t, err)
	must(t, approval.WritePrivate(c.Path, append([]byte("# beacon-managed: "+mac+"\n"), body...)))
}

func TestPairedRulesPinAndServiceRollForward(t *testing.T) {
	dir, p, c := pairedRulesFixture(t)
	must(t, approval.WritePrivate(c.RulesPath(), []byte(initialRules)))
	writeSealFixture(t, dir, p, *c)
	loaded, body, err := localstate.LoadPairedCollector(dir, p)
	must(t, err)
	if loaded.RulesSHA256 != "" || string(body) != initialRules {
		t.Fatal("old collector without the pin was not accepted")
	}
	writeRulesFixture(t, dir, p, c, initialRules)
	newRules := "# Approved replacement\nrules: []\n"
	newPin := fmt.Sprintf("%x", sha256.Sum256([]byte(newRules)))
	stage := c.RulesPath() + "." + newPin
	must(t, approval.WritePrivate(stage, []byte(newRules)))
	lock, err := localstate.LockCollectorSetup(dir)
	must(t, err)
	_, body, err = localstate.RecoverPairedCollector(dir, p, func(*config.Config) bool { return true })
	must(t, err)
	must(t, lock.Close())
	if string(body) != initialRules {
		t.Fatal("a stage without a committed matching pin was published")
	}
	c.RulesSHA256 = newPin
	writeSealFixture(t, dir, p, *c) // crash after committing the seal, before renaming the stage
	obsoleteBody := []byte("# Obsolete stage\nrules: []\n")
	obsolete := fmt.Sprintf("%s.%x", c.RulesPath(), sha256.Sum256(obsoleteBody))
	must(t, approval.WritePrivate(obsolete, obsoleteBody))
	foreign := c.RulesPath() + ".keep"
	must(t, approval.WritePrivate(foreign, obsoleteBody))
	link := c.RulesPath() + "." + strings.Repeat("a", 64)
	must(t, os.Symlink(foreign, link))
	if _, _, err := localstate.LoadPairedCollector(dir, p); err != localstate.ErrPairedRulesPending {
		t.Fatalf("interrupted publication was not recognized: %v", err)
	}
	a, _, stderr := previewCLI()
	if code := a.main(t.Context(), []string{"rules", "check", "--config", c.Path}); code != 1 || !strings.Contains(stderr.String(), localstate.ErrPairedRulesPending.Error()) {
		t.Fatalf("rules check did not report the pending change: %d %s", code, stderr)
	}
	stderr.Reset()
	if code := a.main(t.Context(), []string{"run", "--dry-run", "--once", "--config", c.Path}); code != 1 || !strings.Contains(stderr.String(), localstate.ErrPairedRulesPending.Error()) {
		t.Fatalf("dry run did not report the pending change: %d %s", code, stderr)
	}
	// Start a fixture service with ephemeral listeners and a source-free dry-run child.
	listen := func() ([]net.Listener, error) {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		return []net.Listener{l}, err
	}
	origin, err := localstate.Load(dir)
	must(t, err)
	job := fixtureCommand("rules-collector", dir, c.Path)
	job.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin"}
	job.Stderr = filepath.Join(dir, "rules-fixture.log")
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	lock, err = localstate.LockCollectorSetup(dir)
	must(t, err)
	defer lock.Close()
	done := make(chan error, 1)
	go func() {
		done <- approvalserve.Run(ctx, approvalserve.Options{StateDir: dir, Origin: origin, ListenReview: listen,
			Supervision: &supervisor.Options{Grace: fixtureGrace}, PairedCollectorJob: func() (*supervisor.FixedJob, error) {
				return &supervisor.FixedJob{Command: job}, nil
			}})
	}()
	untilFixture(t, "fixture approval socket with rules handler", func() bool {
		probe, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer cancel()
		b, err := actsocket.Call(probe, dir, approval.Object{"op": "types"}, 0)
		return err == nil && strings.Contains(string(b), `"beacon.rules"`)
	})
	if _, err := os.Stat(stage); err != nil {
		t.Fatalf("approval service consumed the stage while enrollment held the lock: %v", err)
	}
	must(t, lock.Close())
	untilFixture(t, "collector startup after releasing the setup lock", func() bool {
		return strings.Contains(fileText(dir, "rules-fixture.log"), "Dry run: nothing is sent.")
	})
	stop()
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("fixture service did not shut down")
	}
	loaded, body, err = localstate.LoadPairedCollector(dir, p)
	must(t, err)
	if loaded.RulesSHA256 != newPin || string(body) != newRules || fileText(filepath.Dir(stage), filepath.Base(stage)) != "" {
		t.Fatal("service startup did not recover the committed stage")
	}
	if _, err := os.Lstat(obsolete); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("obsolete stage was not cleaned: %v", err)
	}
	for _, name := range []string{foreign, link} {
		if _, err := os.Lstat(name); err != nil {
			t.Fatalf("cleanup touched a non-stage entry: %v", err)
		}
	}
	must(t, approval.WritePrivate(c.RulesPath(), []byte(initialRules)))
	must(t, approval.WritePrivate(stage, []byte("# Bad stage\n")))
	lock, err = localstate.LockCollectorSetup(dir)
	must(t, err)
	defer lock.Close()
	if _, _, err := localstate.PreparePairedCollector(dir, p); err != localstate.ErrPairedRulesChanged {
		t.Fatalf("corrupted stage was accepted: %v", err)
	}
	stderr.Reset()
	if code := a.main(t.Context(), []string{"rules", "check", "--config", c.Path}); code != 1 || !strings.Contains(stderr.String(), localstate.ErrPairedRulesChanged.Error()) {
		t.Fatalf("rules check did not report the mismatch: %d %s", code, stderr)
	}
}

func TestPairedRulesActionChecksBaseAndReadsBack(t *testing.T) {
	dir, prep, c := pairedRulesFixture(t)
	writeRulesFixture(t, dir, prep, c, initialRules)
	settings, err := actionexec.LoadSettings(dir)
	must(t, err)
	now := func() time.Time { return signalSetupTime }
	h := settings.Signal.RulesHandler(dir, now, nil)
	j, err := approval.OpenJournal(dir, now(), "")
	must(t, err)
	defer j.Close()
	base, err := actionexec.RulesBase([]byte(initialRules), c.Seal.Owner)
	must(t, err)
	propose := func(private string) approval.Proposal {
		p, err := j.Add(approval.Request{Type: approval.Rules, Agent: "fixture", Reason: "test", Params: approval.Object{
			"rules": initialRules, "private": private, "base": base,
		}}, approval.PeerLabel{}, now())
		must(t, err)
		return p
	}
	var refusal approval.Refusal
	if _, err := h.Resolve(t.Context(), propose(`{}`)); !errors.As(err, &refusal) || refusal.Code != "no_rules_change" {
		t.Fatalf("unchanged, pinned policy should not be approved: %v", err)
	}
	freeze := func(p approval.Proposal) approval.Frozen {
		r, err := h.Resolve(t.Context(), p)
		must(t, err)
		if r.RulesReview.Application != "Applies at next start." {
			t.Fatal("incorrect collector status")
		}
		f, err := r.Freeze(p, "")
		must(t, err)
		return f
	}
	start := func(f approval.Frozen) approval.View {
		token, err := h.Unlock(&f, make([]byte, 32))
		must(t, err)
		if !token.Empty() {
			t.Fatal("rules unlocked a credential")
		}
		must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, now()))
		v, err := j.StartAsserted(f.ID, now())
		must(t, err)
		return v
	}
	first := freeze(propose(`{"words":["first"]}`))
	stale := freeze(propose(`{"words":["stale"]}`))
	confirmed := freeze(propose(`{"words":["first"]}`))
	unapplied := freeze(propose(`{"words":["unapplied"]}`))
	must(t, h.Run(t.Context(), j, start(first), keychain.Secret{}))
	if _, err := h.Resolve(t.Context(), propose(`{"words":["next"]}`)); err == nil || err.Error() != "base_changed" {
		t.Fatalf("stale base at resolve: %v", err)
	}
	must(t, h.Run(t.Context(), j, start(stale), keychain.Secret{}))
	for _, f := range []approval.Frozen{confirmed, unapplied} {
		start(f)
		must(t, j.Unknown(f.ID, "restart", now()))
		must(t, h.(actionexec.ReadBack).Reconcile(t.Context(), j, f.ID))
	}
	for _, result := range []struct{ id, status, code string }{
		{first.ID, "executed", ""}, {stale.ID, "failed", "base_changed"}, {confirmed.ID, "executed", ""}, {unapplied.ID, "failed", "not_applied"},
	} {
		v, _, err := j.Get(result.id, now())
		must(t, err)
		if v.Status != result.status || v.Outcome == nil || v.Outcome.Error != result.code {
			t.Fatalf("%s did not settle as expected: %s %v", result.id, v.Status, v.Outcome)
		}
	}
}

func TestPairedRulesCollectorReportsSetupLockTimeout(t *testing.T) {
	dir, prep, cfg := pairedRulesFixture(t)
	writeRulesFixture(t, dir, prep, cfg, initialRules)
	lock, err := localstate.LockCollectorSetup(dir)
	must(t, err)
	defer lock.Close()
	next := []byte("# Approved\nrules: []\n")
	cfg.RulesSHA256 = fmt.Sprintf("%x", sha256.Sum256(next))
	stage := cfg.RulesPath() + "." + cfg.RulesSHA256
	must(t, approval.WritePrivate(stage, next))
	writeSealFixture(t, dir, prep, *cfg)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	_, _, err = localstate.LoadPairedCollectorForRun(ctx, dir, prep)
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, localstate.ErrPairedRulesPending) {
		t.Fatalf("expected the lock timeout and initial pending state: %v", err)
	}
	a, _, stderr := previewCLI()
	if code := a.main(ctx, []string{"run", "--once", "--config", cfg.Path, "--vault-dir", dir}); code != 1 ||
		!strings.Contains(stderr.String(), "timed out waiting for the collector setup lock") || strings.Contains(stderr.String(), localstate.ErrPairedRulesPending.Error()) {
		t.Fatalf("run did not report the lock timeout: %d %s", code, stderr)
	}
	if _, err := os.Lstat(stage); err != nil {
		t.Fatalf("failed lock acquisition changed the committed stage: %v", err)
	}
}

func TestPairedRulesRetriesSetupLockWithoutReapplying(t *testing.T) {
	for _, tc := range []struct {
		name      string
		lockError bool
		staleBase bool
	}{
		{name: "contended"},
		{name: "lock validation error", lockError: true},
		{name: "intervening rules change", staleBase: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, prep, c := pairedRulesFixture(t)
			writeRulesFixture(t, dir, prep, c, initialRules)
			settings, err := actionexec.LoadSettings(dir)
			must(t, err)
			now := func() time.Time { return signalSetupTime }
			h := settings.Signal.RulesHandler(dir, now, nil)
			readBack := h.(actionexec.ReadBack)
			j, err := approval.OpenJournal(dir, now(), "")
			must(t, err)
			defer j.Close()
			base, err := actionexec.RulesBase([]byte(initialRules), c.Seal.Owner)
			must(t, err)
			const next = "# Approved\nrules: []\n"
			p, err := j.Add(approval.Request{Type: approval.Rules, Reason: "fixture", Agent: "fixture",
				Params: approval.Object{"base": base, "rules": next, "private": `{}`}}, approval.PeerLabel{}, now())
			must(t, err)
			r, err := h.Resolve(t.Context(), p)
			must(t, err)
			f, err := r.Freeze(p, "")
			must(t, err)
			must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, now()))
			started, err := j.StartAsserted(f.ID, now())
			must(t, err)
			var restore func() error
			if tc.lockError {
				must(t, os.Chmod(dir, 0o750))
				restore = func() error { return os.Chmod(dir, 0o700) }
			} else {
				lock, err := localstate.LockCollectorSetup(dir)
				must(t, err)
				restore = lock.Close
			}
			defer func() { _ = restore() }()
			must(t, h.Run(t.Context(), j, started, keychain.Secret{}))
			must(t, readBack.Reconcile(t.Context(), j, f.ID))
			waiting, _, err := j.Get(f.ID, now())
			must(t, err)
			if waiting.Status != "outcome_unknown" || !waiting.RulesWaitingForLock || waiting.Outcome != nil ||
				fileText(filepath.Dir(c.Path), "rules.yaml") != initialRules {
				t.Fatal("a lock error should leave the approved change retryable without writing rules")
			}
			must(t, restore())
			wantRules, wantStatus, wantCode := next, "executed", ""
			if tc.staleBase {
				wantRules, wantStatus, wantCode = "# Intervening\nrules: []\n", "failed", "base_changed"
				writeRulesFixture(t, dir, prep, c, wantRules)
			}
			must(t, readBack.Reconcile(t.Context(), j, f.ID))
			settled, _, err := j.Get(f.ID, now())
			must(t, err)
			if settled.Status != wantStatus || settled.RulesWaitingForLock || settled.Outcome == nil || settled.Outcome.Error != wantCode {
				t.Fatalf("retry did not settle correctly: %s %v", settled.Status, settled.Outcome)
			}
			info, err := os.Stat(c.Path)
			must(t, err)
			must(t, readBack.Reconcile(t.Context(), j, f.ID))
			after, err := os.Stat(c.Path)
			must(t, err)
			_, body, err := localstate.LoadPairedCollector(dir, prep)
			must(t, err)
			if !os.SameFile(info, after) || string(body) != wantRules {
				t.Fatal("a later read-back wrote the policy again or overwrote an intervening change")
			}
		})
	}
}

func TestPairedRulesReadBackFinishesOnlyApprovedStage(t *testing.T) {
	dir, prep, c := pairedRulesFixture(t)
	writeRulesFixture(t, dir, prep, c, initialRules)
	settings, err := actionexec.LoadSettings(dir)
	must(t, err)
	now := func() time.Time { return signalSetupTime }
	h := settings.Signal.RulesHandler(dir, now, nil)
	readBack := h.(actionexec.ReadBack)
	j, err := approval.OpenJournal(dir, now(), "")
	must(t, err)
	defer j.Close()
	base, err := actionexec.RulesBase([]byte(initialRules), c.Seal.Owner)
	must(t, err)
	const next, private = "# Approved\nrules: []\n", `{"words":["synthetic"]}`
	freeze := func(text, list string) approval.Frozen {
		p, err := j.Add(approval.Request{Type: approval.Rules, Reason: "fixture", Agent: "fixture",
			Params: approval.Object{"base": base, "rules": text, "private": list}}, approval.PeerLabel{}, now())
		must(t, err)
		r, err := h.Resolve(t.Context(), p)
		must(t, err)
		f, err := r.Freeze(p, "")
		must(t, err)
		must(t, j.ApproveAll([]approval.Frozen{f}, []byte("fixture"), nil, now()))
		_, err = j.StartAsserted(f.ID, now())
		must(t, err)
		must(t, j.Unknown(f.ID, "rules_write_unconfirmed", now()))
		return f
	}
	approved := freeze(next, private)
	wrongDigest := freeze("# Other\nrules: []\n", private)
	wrongPrivate := freeze(next, `{"words":["different"]}`)
	c.Seal.Owner, err = approval.ParseRulesPrivate(private)
	must(t, err)
	c.RulesSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(next)))
	stage := c.RulesPath() + "." + c.RulesSHA256
	must(t, approval.WritePrivate(stage, []byte(next)))
	writeSealFixture(t, dir, prep, *c)
	checkUnknown := func(f approval.Frozen) {
		t.Helper()
		must(t, readBack.Reconcile(t.Context(), j, f.ID))
		v, _, err := j.Get(f.ID, now())
		must(t, err)
		if v.Status != "outcome_unknown" || fileText(filepath.Dir(c.Path), "rules.yaml") != initialRules {
			t.Fatal("read-back published an unconfirmed stage")
		}
	}
	checkUnknown(wrongDigest)
	checkUnknown(wrongPrivate)
	must(t, approval.WritePrivate(stage, []byte("# Corrupt stage\n")))
	checkUnknown(approved)
	must(t, approval.WritePrivate(stage, []byte(next)))
	must(t, readBack.Reconcile(t.Context(), j, approved.ID))
	v, _, err := j.Get(approved.ID, now())
	must(t, err)
	if v.Status != "executed" || v.Outcome == nil || v.Outcome.ConfirmedBy != "read_back" || fileText(filepath.Dir(c.Path), "rules.yaml") != next {
		t.Fatal("read-back did not finish and confirm the committed stage")
	}
	if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stage was not consumed: %v", err)
	}
}

func TestPairedRulesCollectorExitAndRecoverWithoutServiceRestart(t *testing.T) {
	dir, prep, cfg := pairedRulesFixture(t)
	writeRulesFixture(t, dir, prep, cfg, initialRules)
	origin, err := localstate.Load(dir)
	must(t, err)
	cmd := fixtureCommand("rules-collector", dir, cfg.Path, "send")
	cmd.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin"}
	cmd.Stderr = filepath.Join(dir, "rules-fixture.log")
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- approvalserve.Run(ctx, approvalserve.Options{StateDir: dir, Origin: origin,
			Supervision:        &supervisor.Options{Grace: fixtureGrace},
			PairedCollectorJob: func() (*supervisor.FixedJob, error) { return &supervisor.FixedJob{Command: cmd}, nil },
			ListenReview: func() ([]net.Listener, error) {
				l, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					return nil, err
				}
				return []net.Listener{l}, nil
			}})
	}()
	defer func() {
		stop()
		select {
		case err := <-done:
			must(t, err)
		case <-time.After(10 * time.Second):
			t.Error("fixture service did not shut down")
		}
	}()
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("fixture collector log: %s", fileText(dir, "rules-fixture.log"))
		}
	})
	untilFixture(t, "first fixture collector pass", func() bool {
		return strings.Contains(fileText(dir, "rules-fixture.log"), "Sent: 0.")
	})
	first := fileText(dir, "rules-collector.pid")
	lock, err := localstate.LockCollectorSetup(dir)
	must(t, err)
	defer lock.Close()
	const next = "# Approved\nrules: []\n"
	cfg.RulesSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(next)))
	stage := cfg.RulesPath() + "." + cfg.RulesSHA256
	must(t, approval.WritePrivate(stage, []byte(next)))
	writeSealFixture(t, dir, prep, *cfg)
	// Simulate the writer dying before rename. No unknown journal entry exists to
	// cause service read-back; the collector child must finish the stage itself.
	untilFixture(t, "code 3 while the writer still holds the lock", func() bool {
		return strings.Contains(fileText(dir, "rules-fixture.log"), "fixture collector exit=3")
	})
	if _, err := os.Lstat(stage); err != nil || fileText(filepath.Dir(cfg.Path), "rules.yaml") != initialRules {
		t.Fatalf("stage was not preserved while the setup lock was held: %v", err)
	}
	must(t, lock.Close())
	untilFixture(t, "code 3 and a new collector pass", func() bool {
		log := fileText(dir, "rules-fixture.log")
		_, after, exited := strings.Cut(log, "fixture collector exit=3")
		return exited && fileText(dir, "rules-collector.pid") != first && strings.Contains(after, "Sent: 0.")
	})
	loaded, body, err := localstate.LoadPairedCollector(dir, prep)
	must(t, err)
	if loaded.RulesSHA256 != cfg.RulesSHA256 || string(body) != next {
		t.Fatal("restarted collector did not publish the committed stage")
	}
	if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stage was not consumed: %v", err)
	}
	probe, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	b, err := actsocket.Call(probe, dir, approval.Object{"op": "types"}, 0)
	must(t, err)
	if !strings.Contains(string(b), `"beacon.rules"`) {
		t.Fatal("the approval service stopped serving during the collector reload")
	}
}
