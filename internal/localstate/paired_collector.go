package localstate

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/vault"
)

const pairedCollectorDir = "signal-collector"
const collectorSealHeader = "# beacon-managed: "

var ErrPairedCollector = errors.New("invalid or changed paired collector configuration; do not edit config.yaml")
var ErrPairedRulesChanged = errors.New("rules.yaml changed outside an approved change")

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

// CheckPairedGmailRules preserves the paired enrollment's metadata-only scope.
func CheckPairedGmailRules(c *config.Config, f *rules.File) error {
	if _, managed := PairedCollectorDir(c.Path); managed {
		for _, s := range c.Sources {
			if s.Kind == "gmail" && f.Lists(s.SourceName(), rules.FieldBody) {
				return errors.New("paired Gmail is headers-only: remove body from Gmail send and hold rules")
			}
		}
	}
	return nil
}

// LoadPairedCollector returns the verified configuration and the exact rules bytes to parse.
// Missing config is distinct from a damaged pair or a missing rules file.
func LoadPairedCollector(dir string, p SignalPreparation) (*config.Config, []byte, error) {
	return loadPairedCollector(dir, p, nil)
}

// RecoverPairedCollector completes only a transaction whose config already committed.
// The caller holds LockCollectorSetup and checks the authenticated config against
// the approved policy through allow before any rename.
func RecoverPairedCollector(dir string, p SignalPreparation, allow func(*config.Config) bool) (*config.Config, []byte, error) {
	return loadPairedCollector(dir, p, allow)
}

// PreparePairedCollector recovers the committed stage, if any, and removes obsolete
// stages at service startup. Caller holds LockCollectorSetup and verified the pair.
func PreparePairedCollector(dir string, p SignalPreparation) (*config.Config, error) {
	c, err := loadPairedCollectorConfig(dir, p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, cleanPairedStages(filepath.Dir(PairedCollectorPath(dir)), "")
	}
	if err != nil {
		return nil, err // do not guess which stages are obsolete if the seal cannot be verified
	}
	if err := cleanPairedStages(filepath.Dir(c.Path), c.RulesSHA256); err != nil {
		return nil, err
	}
	_, err = loadPairedRules(c, func(*config.Config) bool { return true })
	return c, err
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
	if _, err := approval.CheckPrivate(filepath.Dir(path), os.ModeDir|0o700); err != nil {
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
	if _, err := approval.CheckPrivate(c.StatePath(), os.ModeDir|0o700); err != nil {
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
		if !hexDigest(c.RulesSHA256) || allow == nil || !allow(c) {
			return nil, ErrPairedRulesChanged
		}
		// A visible config rename may have been followed by a failed directory flush.
		// Make the seal durable before consuming the matching stage.
		if err := approval.FlushDirectory(filepath.Dir(c.Path)); err != nil {
			return nil, err
		}
		return finishPairedRules(c.RulesPath(), c.RulesSHA256)
	}
	return r, nil
}

func cleanPairedStages(dir, pin string) error {
	if _, err := approval.CheckPrivate(dir, os.ModeDir|0o700); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	removed := false
	for _, entry := range entries {
		digest, ok := strings.CutPrefix(entry.Name(), signalRules+".")
		if !ok || !hexDigest(digest) || digest == pin {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if _, err := approval.CheckPrivate(path, 0o600); errors.Is(err, approval.ErrPrivate) || errors.Is(err, os.ErrNotExist) {
			continue // leave non-stage objects alone, including symlinks and directories
		} else if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		removed = true
	}
	if removed {
		return approval.FlushDirectory(dir)
	}
	return nil
}

// CheckPairedCollectorSeal is a cheap generation check, not authentication. A new
// process authenticates the whole config before using it. No vault read per pass.
func CheckPairedCollectorSeal(c *config.Config) bool {
	if c.ManagedSeal == "" {
		return true
	}
	if _, err := approval.CheckPrivate(filepath.Dir(c.Path), os.ModeDir|0o700); err != nil {
		return false
	}
	f, err := approval.OpenPrivate(c.Path, os.O_RDONLY)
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

func finishPairedRules(path, sha string) ([]byte, error) {
	stage := path + "." + sha
	body, err := readCollectorFile(stage)
	if err != nil || rulesDigest(body) != sha {
		return nil, ErrPairedRulesChanged
	}
	if _, err := approval.CheckPrivate(path, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, ErrPairedRulesChanged
	}
	if err := os.Rename(stage, path); err != nil {
		return nil, err
	}
	if err := approval.FlushDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	return body, nil
}

// ReadPairedCollectorRules also supports a retry after rules were published but before config was activated.
func ReadPairedCollectorRules(dir string) ([]byte, error) {
	parent := filepath.Dir(PairedCollectorPath(dir))
	if _, err := approval.CheckPrivate(parent, os.ModeDir|0o700); err != nil {
		return nil, err
	}
	return readCollectorFile(filepath.Join(parent, signalRules))
}

func readCollectorFile(path string) ([]byte, error) {
	f, err := approval.OpenPrivate(path, os.O_RDONLY)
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
// service start or by read-back of the approved change.
func WritePairedCollector(dir string, p SignalPreparation, c *config.Config, rules []byte) error {
	if !p.MatchesPairedCollector(dir, c) || p.CheckInstance(dir) != nil {
		return ErrPairedCollector
	}
	if len(rules) > collectorFileLimit {
		return ErrPairedCollector
	}
	next := *c
	next.RulesSHA256 = rulesDigest(rules)
	if _, err := approval.CheckPrivate(filepath.Dir(c.Path), os.ModeDir|0o700); err != nil {
		return err
	}
	if err := approval.FlushDirectory(dir); err != nil {
		return err // make the managed directory entry durable before publication
	}
	current, err := ReadPairedCollectorRules(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	stage := current == nil || !bytes.Equal(current, rules)
	if stage {
		if err := approval.WritePrivate(c.RulesPath()+"."+next.RulesSHA256, rules); err != nil {
			return err
		}
	}
	if err := writePairedCollectorConfig(dir, p, &next); err != nil {
		return err
	}
	if stage {
		_, err = finishPairedRules(c.RulesPath(), next.RulesSHA256)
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
	return approval.WritePrivate(c.Path, append([]byte(collectorSealHeader+seal+"\n"), body...))
}
