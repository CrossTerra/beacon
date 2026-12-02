package localstate

import (
	"bytes"
	"crypto/hmac"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/vault"
)

const pairedCollectorDir = "signal-collector"
const collectorSealHeader = "# beacon-managed: "

var ErrPairedCollector = errors.New("invalid or changed paired collector configuration; do not edit config.yaml")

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

// LoadPairedCollector returns the verified configuration and the exact rules bytes to parse.
// Missing config is distinct from a damaged pair or a missing rules file.
func LoadPairedCollector(dir string, p SignalPreparation) (*config.Config, []byte, error) {
	path := PairedCollectorPath(dir)
	if _, err := approval.CheckPrivate(filepath.Dir(path), os.ModeDir|0o700); err != nil {
		return nil, nil, err
	}
	b, err := readCollectorFile(path)
	if err != nil {
		return nil, nil, err
	}
	header, body, ok := bytes.Cut(b, []byte("\n"))
	if !ok || !bytes.HasPrefix(header, []byte(collectorSealHeader)) || p.CheckInstance(dir) != nil {
		return nil, nil, ErrPairedCollector
	}
	seal, err := vault.CollectorConfigSeal(dir, p.Pair(), p.Handle, p.Journal, body)
	if err != nil || !hmac.Equal(header[len(collectorSealHeader):], []byte(seal)) {
		return nil, nil, ErrPairedCollector
	}
	c, err := config.Parse(body)
	if err != nil {
		return nil, nil, ErrPairedCollector
	}
	c.Path = path
	if !p.MatchesPairedCollector(dir, c) {
		return nil, nil, ErrPairedCollector
	}
	if _, err := approval.CheckPrivate(c.StatePath(), os.ModeDir|0o700); err != nil {
		return nil, nil, ErrPairedCollector
	}
	r, err := ReadPairedCollectorRules(dir)
	if err != nil {
		return nil, nil, ErrPairedCollector
	}
	return c, r, nil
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
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		return nil, ErrPairedCollector
	}
	return b, nil
}

// WritePairedCollector publishes the config last: a send-mode reader never sees it before the
// caller has saved the credentials, rules and acceptance. Caller holds LockCollectorSetup.
func WritePairedCollector(dir string, p SignalPreparation, c *config.Config) error {
	if !p.MatchesPairedCollector(dir, c) || p.CheckInstance(dir) != nil {
		return ErrPairedCollector
	}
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
