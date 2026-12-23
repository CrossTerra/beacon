package approval

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"regexp"

	"github.com/CrossTerra/beacon/internal/statefile"
)

// Crockford encoding with the leading padding, version 7 and RFC 9562 variant bits fixed.
var runnerIDPattern = regexp.MustCompile(`^run_[0-7][` + statefile.Crockford + `]{9}[ef][` + statefile.Crockford + `]{2}[89abrstv][` + statefile.Crockford + `]{12}$`)

const maxSafeInteger = statefile.MaxSafeInteger

var (
	newID = statefile.NewID
)

func nonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func digest(v Object) (string, error) {
	b, err := Canonical(v)
	if err != nil {
		return "", err
	}
	d := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(d[:]), nil
}
