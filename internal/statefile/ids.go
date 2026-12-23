package statefile

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"strings"
	"time"
)

// Crockford is the base-32 alphabet of Signal's IDs.
const Crockford = "0123456789abcdefghjkmnpqrstvwxyz"

// NewID makes a new ID with prefix, an RFC 9562 UUIDv7 for at in Signal's Crockford encoding.
func NewID(prefix string, at time.Time) (string, error) {
	ms := at.UnixMilli()
	if ms < 0 || ms >= 1<<48 {
		return "", errors.New("time outside UUIDv7 range")
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:], uint64(ms)<<16)
	_, _ = rand.Read(b[6:])
	b[6] = b[6]&15 | 0x70
	b[8] = b[8]&63 | 0x80
	hi, lo := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
	var encoded [26]byte
	for i := len(encoded) - 1; i >= 0; i-- {
		encoded[i] = Crockford[lo&31]
		lo, hi = lo>>5|hi<<59, hi>>5
	}
	return prefix + "_" + string(encoded[:]), nil
}

// NewJobID names one supervised job that is not a journal run, such as a review loop's Git
// command, for the reaper's bookkeeping. It carries no authority.
func NewJobID(at time.Time) (string, error) { return NewID("run", at) }

// ValidID checks the prefix and Signal's Crockford encoding of an RFC 9562 UUIDv7.
func ValidID(id, prefix string) bool {
	s, ok := strings.CutPrefix(id, prefix+"_")
	if !ok || len(s) != 26 || s[0] > '7' {
		return false
	}
	var hi, lo uint64
	for i := range len(s) {
		d := strings.IndexByte(Crockford, s[i])
		if d < 0 {
			return false
		}
		hi, lo = hi<<5|lo>>59, lo<<5|uint64(d)
	}
	return (hi>>12)&15 == 7 && lo>>62 == 2
}

// IDTime returns the UUIDv7 timestamp for display and ordering, not authorization.
func IDTime(id, prefix string) time.Time {
	if !ValidID(id, prefix) {
		return time.Time{}
	}
	var ms int64
	for _, c := range id[len(prefix)+1 : len(prefix)+11] {
		ms = ms<<5 | int64(strings.IndexRune(Crockford, c))
	}
	return time.UnixMilli(ms).UTC()
}
