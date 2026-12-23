package localstate

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/statefile"
)

func TestPreparePairedRulesRollsForwardDespiteCleanupFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"remove", os.ErrPermission},
		{"directory flush", syscall.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			approved := []byte("# Approved replacement\nrules: []\n")
			c := &config.Config{Path: filepath.Join(dir, signalConfig), Rules: signalRules, RulesSHA256: rulesDigest(approved)}
			stage := c.RulesPath() + "." + c.RulesSHA256
			for path, body := range map[string][]byte{c.RulesPath(): []byte("rules: []\n"), stage: approved} {
				if err := statefile.WritePrivate(path, body); err != nil {
					t.Fatal(err)
				}
			}
			failed, err := preparePairedRules(c, func(parent, pin string) error {
				if parent != dir || pin != c.RulesSHA256 {
					t.Fatal("cleanup received the wrong directory or pin")
				}
				if body, err := readCollectorFile(c.RulesPath()); err != nil || !bytes.Equal(body, approved) {
					t.Fatalf("cleanup ran before the approved rules were published: %v", err)
				}
				if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("cleanup ran before the stage was consumed: %v", err)
				}
				return tc.err
			})
			if !failed || err != nil {
				t.Fatalf("cleanup failure should warn without blocking readiness: warning=%v err=%v", failed, err)
			}
		})
	}
}

func TestLoadPairedRulesReportsPendingWhenStageCannotBePublished(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	approved := []byte("# Approved replacement\nrules: []\n")
	c := &config.Config{Path: filepath.Join(dir, signalConfig), Rules: signalRules, RulesSHA256: rulesDigest(approved)}
	stage := c.RulesPath() + "." + c.RulesSHA256
	if err := statefile.WritePrivate(stage, approved); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "unapproved.yaml")
	if err := os.Symlink(target, c.RulesPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPairedRules(c, func(*config.Config) bool { return true }); !errors.Is(err, ErrPairedRulesPending) {
		t.Fatalf("verified stage with a blocked rename: %v", err)
	}
	if got, err := os.Readlink(c.RulesPath()); err != nil || got != target {
		t.Fatalf("recovery replaced an unsafe target: %v", err)
	}
	if body, err := readCollectorFile(stage); err != nil || !bytes.Equal(body, approved) {
		t.Fatalf("recovery did not preserve the valid stage: %v", err)
	}
}
