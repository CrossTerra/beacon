package vault

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// CollectorConfigSeal authenticates managed config bytes, including any rules digest.
// The vault key stays here; rotating Signal credentials does not rotate the seal.
func CollectorConfigSeal(dir string, pair SignalPair, handle, journal string, body []byte) (string, error) {
	u, err := openSignalPair(dir)
	if err != nil {
		return "", err
	}
	defer u.Close()
	if ok, err := u.existing(&pair, false); err != nil || !ok || pair.Activation == [32]byte{} {
		return "", ErrConflict
	}
	if checkPairKey(context.Background(), dir, u.key) != nil || checkDatabaseBase(dir, u.base, u.info) != nil {
		return "", ErrConflict
	}
	m := hmac.New(sha256.New, u.key)
	m.Write([]byte(strings.Join([]string{"beacon collector config v1", pair.Origin, pair.Person, pair.CollectorActor, handle, journal, ""}, "\x00")))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil)), nil
}
