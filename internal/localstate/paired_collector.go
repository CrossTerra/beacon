package localstate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/statefile"
	"github.com/CrossTerra/beacon/internal/vault"
)

const pairedCollectorDir = "signal-collector"
const collectorSealHeader = "# beacon-managed: "

var ErrPairedCollector = errors.New("invalid or changed paired collector configuration; do not edit config.yaml")
var ErrPairedRulesChanged = errors.New("rules.yaml changed outside an approved change")
var ErrPairedRulesPending = errors.New("an approved rules change is still being applied")

const collectorFileLimit = 1 << 20

func PairedCollectorPath(dir string) string {
	return filepath.Join(dir, pairedCollectorDir, signalConfig)
}

func PairedCollectorDir(path string) (string, bool) {
	parent := filepath.Dir(path)
	return filepath.Dir(parent), filepath.Base(parent) == pairedCollectorDir && filepath.Base(path) == signalConfig
}

// NewPairedCollector derives the immutable paths and Signal binding from the starter.
func (p SignalPreparation) NewPairedCollector(dir string) *config.Config {
	c := p.CollectorConfig(dir)
	c.Path = PairedCollectorPath(dir)
	return c
}

func (p SignalPreparation) MatchesPairedCollector(dir string, c *config.Config) bool {
	want := p.NewPairedCollector(dir)
	return c.Path == want.Path && c.Signal == want.Signal && c.Person.Handle == want.Person.Handle &&
		c.State == want.State && c.Rules == want.Rules
}

var ErrPairedGmailHeadersOnly = errors.New("paired Gmail is headers-only until you grant email text access; remove body from Gmail send and hold rules")
var ErrPairedEmailTextPrivateList = errors.New("paired Gmail email text requires a nonempty private list")

// CheckPairedGmailConsent checks terminal consent without consulting the private list.
// Use this alone at proposal intake, where an edit must not reveal list membership.
func CheckPairedGmailConsent(c *config.Config, f *rules.File) error {
	_, err := pairedGmailBody(c, f)
	return err
}

// CheckPairedGmailRules also requires a nonempty private list for body rules.
func CheckPairedGmailRules(c *config.Config, f *rules.File) error {
	body, err := pairedGmailBody(c, f)
	if err == nil && body && c.Seal.Owner.Empty() {
		return ErrPairedEmailTextPrivateList
	}
	return err
}

func pairedGmailBody(c *config.Config, f *rules.File) (bool, error) {
	var body bool
	if _, managed := PairedCollectorDir(c.Path); managed {
		for _, s := range c.Sources {
			if s.Kind != "gmail" || !f.Lists(s.SourceName(), rules.FieldBody) {
				continue
			}
			if !s.EmailText {
				return false, ErrPairedGmailHeadersOnly
			}
			body = true
		}
	}
	return body, nil
}

// LoadPairedCollector returns the verified configuration and the exact rules bytes to parse.
// Missing config is distinct from a damaged pair or a missing rules file.
func LoadPairedCollector(dir string, p SignalPreparation) (*config.Config, []byte, error) {
	return loadPairedCollector(dir, p, nil)
}

// LoadPairedCollectorForRun lets a starting sender recover a committed stage
// even if the approval service did not restart. Never publish from dry-run mode.
func LoadPairedCollectorForRun(ctx context.Context, dir string, p SignalPreparation) (*config.Config, []byte, error) {
	c, body, err := LoadPairedCollector(dir, p)
	if !errors.Is(err, ErrPairedRulesPending) && !errors.Is(err, ErrPairedRulesChanged) {
		return c, body, err
	}
	// Reload both files under the lock: the first read may have raced publication.
	wait, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	lock, lockErr := WaitCollectorSetup(wait, dir)
	if lockErr != nil {
		return nil, nil, fmt.Errorf("acquire collector setup lock: %w (initial rules load: %w)", lockErr, err)
	}
	defer lock.Close()
	return RecoverPairedCollector(dir, p, func(c *config.Config) bool { return c.Mode == config.Send })
}

// RecoverPairedCollector completes only a transaction whose config already committed.
// The caller holds LockCollectorSetup and checks the authenticated config against
// the approved policy through allow before any rename.
func RecoverPairedCollector(dir string, p SignalPreparation, allow func(*config.Config) bool) (*config.Config, []byte, error) {
	return loadPairedCollector(dir, p, allow)
}

// PreparePairedCollector recovers the committed stage, if any, then tries to
// remove obsolete stages. Cleanup failure is reported separately from readiness.
// Caller holds LockCollectorSetup and verified the pair.
func PreparePairedCollector(dir string, p SignalPreparation) (cfg *config.Config, cleanupFailed bool, err error) {
	c, err := loadPairedCollectorConfig(dir, p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, cleanPairedStages(filepath.Dir(PairedCollectorPath(dir)), "") != nil, nil
	}
	if err != nil {
		return nil, false, err // do not guess which stages are obsolete if the seal cannot be verified
	}
	failed, err := preparePairedRules(c, cleanPairedStages)
	return c, failed, err
}

func preparePairedRules(c *config.Config, clean func(dir, pin string) error) (bool, error) {
	_, err := loadPairedRules(c, func(*config.Config) bool { return true })
	return clean(filepath.Dir(c.Path), c.RulesSHA256) != nil, err
}

func loadPairedCollector(dir string, p SignalPreparation, allow func(*config.Config) bool) (*config.Config, []byte, error) {
	c, err := loadPairedCollectorConfig(dir, p)
	if err != nil {
		return nil, nil, err
	}
	r, err := loadPairedRules(c, allow)
	if err != nil {
		return nil, nil, err
	}
	return c, r, nil
}

func loadPairedCollectorConfig(dir string, p SignalPreparation) (*config.Config, error) {
	path := PairedCollectorPath(dir)
	if _, err := statefile.CheckPrivate(filepath.Dir(path), os.ModeDir|0o700); err != nil {
		return nil, err
	}
	b, err := readCollectorFile(path)
	if err != nil {
		return nil, err
	}
	header, body, ok := bytes.Cut(b, []byte("\n"))
	if !ok || !bytes.HasPrefix(header, []byte(collectorSealHeader)) || p.CheckInstance(dir) != nil {
		return nil, ErrPairedCollector
	}
	seal, err := vault.CollectorConfigSeal(dir, p.Pair(), p.Handle, p.Journal, body)
	if err != nil || !hmac.Equal(header[len(collectorSealHeader):], []byte(seal)) {
		return nil, ErrPairedCollector
	}
	c, err := config.Parse(body)
	if err != nil {
		return nil, ErrPairedCollector
	}
	c.Path = path
	c.ManagedSeal = seal
	if !p.MatchesPairedCollector(dir, c) {
		return nil, ErrPairedCollector
	}
	if _, err := statefile.CheckPrivate(c.StatePath(), os.ModeDir|0o700); err != nil {
		return nil, ErrPairedCollector
	}
	return c, nil
}

func loadPairedRules(c *config.Config, allow func(*config.Config) bool) ([]byte, error) {
	r, err := readCollectorFile(c.RulesPath())
	if c.RulesSHA256 == "" {
		// Older installations did not pin rules. Their first approved publication pins them.
		if err != nil {
			return nil, ErrPairedCollector
		}
	} else if !hexDigest(c.RulesSHA256) || err != nil || rulesDigest(r) != c.RulesSHA256 {
		if !hexDigest(c.RulesSHA256) {
			return nil, ErrPairedRulesChanged
		}
		stage, body, err := readPairedStage(c.RulesPath(), c.RulesSHA256)
		if err != nil {
			return nil, err
		}
		if allow == nil || !allow(c) {
			return nil, ErrPairedRulesPending
		}
		// A visible config rename may have been followed by a failed directory flush.
		// Make the seal durable before consuming the matching stage.
		if err := statefile.FlushDirectory(filepath.Dir(c.Path)); err != nil {
			return nil, ErrPairedRulesPending
		}
		if err := publishPairedStage(stage, c.RulesPath()); err != nil {
			return nil, ErrPairedRulesPending
		}
		return body, nil
	}
	return r, nil
}

func cleanPairedStages(dir, pin string) error {
	if _, err := statefile.CheckPrivate(dir, os.ModeDir|0o700); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	removed := false
	var cleanupErr error
	for _, entry := range entries {
		digest, ok := strings.CutPrefix(entry.Name(), signalRules+".")
		if !ok || !hexDigest(digest) || digest == pin {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if _, err := statefile.CheckPrivate(path, 0o600); errors.Is(err, statefile.ErrPrivate) || errors.Is(err, os.ErrNotExist) {
			continue // leave non-stage objects alone, including symlinks and directories
		} else if err != nil {
			cleanupErr = errors.Join(cleanupErr, err)
			continue
		}
		if err := os.Remove(path); err != nil {
			cleanupErr = errors.Join(cleanupErr, err)
			continue
		}
		removed = true
	}
	if removed {
		cleanupErr = errors.Join(cleanupErr, statefile.FlushDirectory(dir))
	}
	return cleanupErr
}

// CheckPairedCollectorSeal is a cheap generation check, not authentication. A new
// process authenticates the whole config before using it. No vault read per pass.
func CheckPairedCollectorSeal(c *config.Config) bool {
	if c.ManagedSeal == "" {
		return true
	}
	if _, err := statefile.CheckPrivate(filepath.Dir(c.Path), os.ModeDir|0o700); err != nil {
		return false
	}
	f, err := statefile.OpenPrivate(c.Path, os.O_RDONLY)
	if err != nil {
		return false
	}
	defer f.Close()
	header, err := bufio.NewReaderSize(f, 128).ReadSlice('\n')
	return err == nil && string(header) == collectorSealHeader+c.ManagedSeal+"\n"
}

func rulesDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func readPairedStage(path, sha string) (string, []byte, error) {
	stage := path + "." + sha
	body, err := readCollectorFile(stage)
	if err != nil || rulesDigest(body) != sha {
		return "", nil, ErrPairedRulesChanged
	}
	return stage, body, nil
}

func publishPairedStage(stage, path string) error {
	if _, err := statefile.CheckPrivate(path, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(stage, path); err != nil {
		return err
	}
	return statefile.FlushDirectory(filepath.Dir(path))
}

// ReadPairedCollectorRules also supports a retry after rules were published but before config was activated.
func ReadPairedCollectorRules(dir string) ([]byte, error) {
	parent := filepath.Dir(PairedCollectorPath(dir))
	if _, err := statefile.CheckPrivate(parent, os.ModeDir|0o700); err != nil {
		return nil, err
	}
	return readCollectorFile(filepath.Join(parent, signalRules))
}

func readCollectorFile(path string) ([]byte, error) {
	f, err := statefile.OpenPrivate(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, collectorFileLimit+1))
	if err != nil || len(b) > collectorFileLimit {
		return nil, ErrPairedCollector
	}
	return b, nil
}

// WritePairedCollector stages exact rules, commits the sealed pin, then renames the
// staged rules into place. Caller holds LockCollectorSetup and has saved enrollment
// credentials and acceptance, if any. A failed final rename can be recovered at
// service or collector start, or by read-back of the approved change.
func WritePairedCollector(dir string, p SignalPreparation, c *config.Config, rules []byte) error {
	if !p.MatchesPairedCollector(dir, c) || p.CheckInstance(dir) != nil {
		return ErrPairedCollector
	}
	if len(rules) > collectorFileLimit {
		return ErrPairedCollector
	}
	next := *c
	next.RulesSHA256 = rulesDigest(rules)
	if _, err := statefile.CheckPrivate(filepath.Dir(c.Path), os.ModeDir|0o700); err != nil {
		return err
	}
	if err := statefile.FlushDirectory(dir); err != nil {
		return err // make the managed directory entry durable before publication
	}
	current, err := ReadPairedCollectorRules(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	stage := current == nil || !bytes.Equal(current, rules)
	if stage {
		if err := statefile.WritePrivate(c.RulesPath()+"."+next.RulesSHA256, rules); err != nil {
			return err
		}
	}
	if err := writePairedCollectorConfig(dir, p, &next); err != nil {
		return err
	}
	if stage {
		path := c.RulesPath()
		staged, _, err := readPairedStage(path, next.RulesSHA256)
		if err != nil {
			return err
		}
		return publishPairedStage(staged, path)
	}
	return err
}

func writePairedCollectorConfig(dir string, p SignalPreparation, c *config.Config) error {
	body, err := c.Marshal()
	if err != nil {
		return err
	}
	seal, err := vault.CollectorConfigSeal(dir, p.Pair(), p.Handle, p.Journal, body)
	if err != nil {
		return err
	}
	return statefile.WritePrivate(c.Path, append([]byte(collectorSealHeader+seal+"\n"), body...))
}
