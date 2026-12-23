// Package service handles the supervised collector's last-pass record and log rotation.
package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/source"
	"github.com/CrossTerra/beacon/internal/statefile"
)

const (
	// StdoutName and StderrName are the log files in the state directory.
	StdoutName = "service.stdout.log"
	StderrName = "service.stderr.log"
	// PassName is the last send pass, in the state directory.
	PassName = "pass.json"

	// BackoffCap is the longest a poll loop waits before a non-zero exit on a persistent failure.
	BackoffCap = 30 * time.Minute

	// LogMaxBytes is the size at which a service log is rotated.
	LogMaxBytes = 1 << 20
	// rotateReadMax is the largest log that is copied aside. A larger file is truncated without a copy, so a
	// pathological file is not read into memory.
	rotateReadMax = 8 << 20
)

// Rotate copies path aside to path.1 and truncates it when it is at least limit bytes.
//
// The supervisor holds the log descriptor open and writes with append. A rename would leave that descriptor on the old
// inode, so the file is truncated in place. The copy happens first. A file larger than rotateReadMax is truncated
// without a copy.
func Rotate(path string, limit int64) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && info.Size() < limit) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Size() <= rotateReadMax {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := writeFile(path+".1", data); err != nil {
			return err
		}
	}
	return os.Truncate(path, 0)
}

func writeFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// Pass is the last send pass, as status reports it. It holds no item content.
type Pass struct {
	At      time.Time `json:"at"`
	Outcome string    `json:"outcome"`
	Lease   string    `json:"lease,omitempty"`
	Holder  string    `json:"holder,omitempty"`
	// LeaseUntil is the held lease's local deadline. Older records did not store it.
	LeaseUntil  *time.Time `json:"lease_until,omitempty"`
	LeaseReason string     `json:"lease_reason,omitempty"`
	SendReason  string     `json:"send_reason,omitempty"`
	// Failures is the streak of failed starts. It sets the backoff. A clean pass leaves it zero.
	Failures int `json:"failures,omitempty"`
	// Withheld are personal sources whose send items did not pass the personal restriction gate.
	Withheld []Withheld `json:"withheld,omitempty"`
	// WithheldOmitted names the sources (by WithheldKey) that have rows left out of Withheld: past MaxWithheld, or
	// a row a record cannot carry. A source's entry clears when its next pass is recorded.
	WithheldOmitted []string `json:"withheld_omitted,omitempty"`
	// WithheldOverflow means more sources had rows left out than WithheldOmitted can name. Only a pass that
	// refreshes every source clears it.
	WithheldOverflow bool `json:"withheld_overflow,omitempty"`
	// Held counts every item in the hold queue after the pass, by source and reason. Nil when not counted,
	// including in records written before Beacon counted it. Held items are not sent.
	Held *Held `json:"held,omitempty"`
}

// Held is the hold queue's size: a total and a count per source and reason, never content. Incomplete means By
// lists only some of the queue (too many pairs, or a source name or reason a record cannot carry); Items still
// counts every held item.
type Held struct {
	Items      int         `json:"items"`
	By         []HeldCount `json:"by"`
	Incomplete bool        `json:"incomplete,omitempty"`
}

// HeldCount is how many items of one source are held for one reason.
type HeldCount struct {
	Source string `json:"source"`
	Reason string `json:"reason"`
	Items  int    `json:"items"`
}

// Reasons an item is held. HeldRule is a matching hold rule; HeldUnlabelled is a row with no reason (a
// projection failure, or an older row that cannot be told apart from a rule hold); the others are fixed codes
// for a hold the collector forced.
const (
	HeldRule            = "hold"
	HeldUnlabelled      = "unlabelled"
	HeldBodyNeedsSeal   = "body_needs_seal"
	HeldSensitiveShared = "sensitive_shared"
)

// MaxHeldCounts bounds the source and reason pairs a pass record keeps.
const MaxHeldCounts = 64

// HeldReason reports whether reason is a code a held count can carry.
func HeldReason(reason string) bool {
	switch reason {
	case HeldRule, HeldUnlabelled, HeldBodyNeedsSeal, HeldSensitiveShared, WithheldUnrestricted, WithheldUnconfirmed, WithheldBindingMissing:
		return true
	}
	return false
}

// NewHeld builds the summary for a pass record. Every positive count goes into the total. A pair whose source
// name or reason a record cannot carry, or beyond the first MaxHeldCounts, is left out of By, and the summary is
// marked incomplete rather than dropped.
func NewHeld(counts []HeldCount) *Held {
	h := &Held{By: make([]HeldCount, 0, min(len(counts), MaxHeldCounts))}
	for _, c := range counts {
		if c.Items <= 0 {
			continue
		}
		h.Items += c.Items
		if len(h.By) == MaxHeldCounts || !sourcePattern.MatchString(c.Source) || !HeldReason(c.Reason) {
			h.Incomplete = true
			continue
		}
		h.By = append(h.By, c)
	}
	return h
}

func (h *Held) valid() bool {
	if h.By == nil || len(h.By) > MaxHeldCounts || h.Items < 0 {
		return false
	}
	total := 0
	for _, c := range h.By {
		if !sourcePattern.MatchString(c.Source) || !HeldReason(c.Reason) || c.Items <= 0 {
			return false
		}
		total += c.Items
	}
	if h.Incomplete {
		return total < h.Items
	}
	return total == h.Items
}

// Withheld is one personal source a pass did not send for. Every field is a name or a fixed code, never content.
type Withheld struct {
	Source string `json:"source"`
	Prefix string `json:"prefix"`
	Reason string `json:"reason"`
}

// MaxWithheld bounds the withheld rows a pass record keeps.
const MaxWithheld = 16

// WithheldIncomplete reports whether some withheld rows were left out of the record.
func (p Pass) WithheldIncomplete() bool { return len(p.WithheldOmitted) != 0 || p.WithheldOverflow }

// WithheldKey is how WithheldOmitted names a source: its name, or a digest of a name a record cannot carry, so
// the source's next pass can still clear its entry. A digest key starts with "#", which no source name contains,
// so it can never equal a configured name.
func WithheldKey(source string) string {
	if sourcePattern.MatchString(source) {
		return source
	}
	sum := sha256.Sum256([]byte(source))
	return "#" + hex.EncodeToString(sum[:8])
}

// NewWithheld keeps the rows a pass record can carry, at most MaxWithheld, and returns the keys of the sources
// whose rows were left out. It never fails, so a long or malformed list cannot cost the whole record and the
// counts beside it.
func NewWithheld(rows []Withheld) ([]Withheld, []string) {
	var out []Withheld
	var omitted []string
	for _, w := range rows {
		if len(out) == MaxWithheld || !validWithheld(w) {
			if key := WithheldKey(w.Source); !slices.Contains(omitted, key) {
				omitted = append(omitted, key)
			}
			continue
		}
		out = append(out, w)
	}
	return out, omitted
}

// personalPrefix reports whether prefix is one Beacon itself produces: a personal stem with "*".
func personalPrefix(prefix string) bool {
	stem, ok := strings.CutSuffix(prefix, "*")
	return ok && slices.Contains(source.PersonalStems, stem)
}

func validWithheld(w Withheld) bool {
	if !sourcePattern.MatchString(w.Source) || !personalPrefix(w.Prefix) {
		return false
	}
	switch w.Reason {
	case WithheldUnrestricted, WithheldUnconfirmed, WithheldBindingMissing, WithheldUnknown:
		return true
	}
	return false
}

// Reasons a pass withholds a personal source.
const (
	WithheldUnrestricted   = "prefix_unrestricted"
	WithheldUnconfirmed    = "prefix_unconfirmed"
	WithheldBindingMissing = "binding_missing"
	WithheldUnknown        = "restrictions_unknown"
)

// Lease values recorded on a pass.
const (
	LeaseHeld     = "held"
	LeaseOther    = "other"
	LeaseNotTaken = "not_taken"
)

var (
	outcomePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	holderPattern  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	sourcePattern  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	omittedPattern = regexp.MustCompile(`^#[0-9a-f]{16}$`)
)

// ErrPass means the pass record is missing a required field or is not in the fixed set. Its text is fixed: it does
// not include the file.
var ErrPass = errors.New("service: pass record is unreadable")

// WritePass writes the pass record atomically, mode 0600, synced.
func WritePass(dir string, p Pass) error {
	if err := validate(p); err != nil {
		return err
	}
	p.At = p.At.UTC()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeAtomic(dir, PassName, data)
}

// ReadPass reads the pass record. It is the one reader for pass.json: it opens only a private regular file owned
// by this user (statefile.OpenPrivate), so a FIFO cannot block it and a symlink, hard link or shared file cannot
// supply a record. A missing file is os.ErrNotExist. Any other problem is ErrPass, which carries none of the file.
func ReadPass(dir string) (Pass, error) {
	f, err := statefile.OpenPrivate(filepath.Join(dir, PassName), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return Pass{}, err
	}
	if err != nil {
		return Pass{}, ErrPass
	}
	defer f.Close()
	return DecodePass(f)
}

// DecodePass reads a pass record from r, which the caller opened. Any problem is ErrPass, which carries none of
// the record.
func DecodePass(r io.Reader) (Pass, error) {
	var p Pass
	dec := json.NewDecoder(io.LimitReader(r, 1<<14))
	if err := dec.Decode(&p); err != nil {
		return Pass{}, ErrPass
	}
	if err := validate(p); err != nil {
		return Pass{}, ErrPass
	}
	p.At = p.At.UTC()
	return p, nil
}

func validate(p Pass) error {
	if p.At.IsZero() || !outcomePattern.MatchString(p.Outcome) {
		return ErrPass
	}
	switch p.Lease {
	case "", LeaseHeld, LeaseOther, LeaseNotTaken:
	default:
		return ErrPass
	}
	if p.Holder != "" && !holderPattern.MatchString(p.Holder) {
		return ErrPass
	}
	if p.Lease == LeaseHeld && p.Holder == "" {
		return ErrPass
	}
	if len(p.Withheld) > MaxWithheld {
		return ErrPass
	}
	for _, w := range p.Withheld {
		if !validWithheld(w) {
			return ErrPass
		}
	}
	if len(p.WithheldOmitted) > MaxHeldCounts {
		return ErrPass
	}
	for _, key := range p.WithheldOmitted {
		if !sourcePattern.MatchString(key) && !omittedPattern.MatchString(key) {
			return ErrPass
		}
	}
	if p.Lease != LeaseHeld && p.Holder != "" {
		return ErrPass
	}
	if p.LeaseUntil != nil && (p.Lease != LeaseHeld || p.LeaseUntil.IsZero()) {
		return ErrPass
	}
	for _, reason := range []string{p.LeaseReason, p.SendReason} {
		if reason != "" && !outcomePattern.MatchString(reason) {
			return ErrPass
		}
	}
	if p.Failures < 0 {
		return ErrPass
	}
	if p.Held != nil && !p.Held.valid() {
		return ErrPass
	}
	return nil
}

// Failed reports whether outcome is a recorded failure, not a clean pass or a stop.
func Failed(outcome string) bool {
	return outcome != "" && outcome != "ok" && outcome != "stopped" && outcomePattern.MatchString(outcome)
}

// NextFailures is the streak after one more failure. A clean previous pass starts it at 1.
func NextFailures(prev Pass, ok bool) int {
	if !ok || !Failed(prev.Outcome) {
		return 1
	}
	n := prev.Failures
	if n < 1 {
		n = 1
	}
	if n >= 1000 {
		return 1000
	}
	return n + 1
}

// Backoff is how long to wait before a non-zero exit: one poll interval, doubling, capped at BackoffCap.
func Backoff(poll time.Duration, failures int) time.Duration {
	if poll <= 0 {
		poll = time.Minute
	}
	if failures < 1 {
		failures = 1
	}
	d := poll
	for i := 1; i < failures && d < BackoffCap; i++ {
		if d > BackoffCap/2 {
			return BackoffCap
		}
		d *= 2
	}
	if d > BackoffCap {
		return BackoffCap
	}
	return d
}

func writeAtomic(dir, name string, data []byte) error {
	tmp, err := os.CreateTemp(dir, name+".tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(dir, name)); err != nil {
		return err
	}
	cleanup = false
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// FormatPass is the last pass as `beacon status` prints it.
func FormatPass(pass Pass, passErr error) string {
	head, withheld := passLines(pass, passErr)
	return head + withheld
}

// passLines are the last pass's time, outcome, lease and holder, and a line per personal source it withheld.
func passLines(pass Pass, passErr error) (string, string) {
	last, outcome, lease, holder := "none", "none", "none", "none"
	switch {
	case passErr == nil && !pass.At.IsZero():
		last = pass.At.UTC().Format(time.RFC3339)
		outcome = pass.Outcome
		if pass.Lease != "" {
			lease = pass.Lease
		}
		switch {
		case pass.Holder != "":
			holder = pass.Holder
		case pass.Lease == LeaseOther:
			holder = "another instance"
		}
	case passErr != nil && !errors.Is(passErr, os.ErrNotExist):
		last, outcome = "unreadable", "unreadable"
	}
	head := fmt.Sprintf("last_pass: %s\noutcome: %s\nlease: %s\nholder: %s\n", last, outcome, lease, holder)
	withheld := ""
	if passErr == nil {
		// One line per personal source the last pass did not send for, and why: ask Signal's admin to restrict the
		// prefix, or give Beacon's key the read scope.
		for _, w := range pass.Withheld {
			withheld += fmt.Sprintf("withheld: %s %s %s\n", w.Source, w.Prefix, w.Reason)
		}
		if pass.WithheldIncomplete() {
			withheld += "withheld: more rows not listed\n"
		}
	}
	return head, withheld + heldLines(pass, passErr)
}

// heldLines are the hold queue's size after the last pass: a total, then a line per source and reason.
func heldLines(pass Pass, passErr error) string {
	switch {
	case passErr != nil && errors.Is(passErr, os.ErrNotExist):
		return "held: none recorded\n"
	case passErr != nil || pass.Held == nil:
		return "held: unknown\n"
	case pass.Held.Items == 0:
		return "held: 0\n"
	}
	out := fmt.Sprintf("held: %d, not sent (held items cannot be released yet)\n", pass.Held.Items)
	for _, c := range pass.Held.By {
		out += fmt.Sprintf("held: %s %s %d\n", c.Source, c.Reason, c.Items)
	}
	if pass.Held.Incomplete {
		out += "held: breakdown incomplete; the total counts every held item\n"
	}
	return out
}
