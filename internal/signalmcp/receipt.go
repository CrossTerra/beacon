package signalmcp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
	"golang.org/x/sys/unix"
)

// Binding comes from the trusted launcher, never from an MCP message. Session is a local
// receipt namespace and a proposer label, not a claim of identity to the Beacon service.
type Binding struct {
	StateDir, Checkout, Model, Session string
}

func (b Binding) proposal(prompt, reason string) approval.Object {
	return approval.Object{
		"op": "propose", "type": string(approval.Run), "reason": reason,
		"agent":  approval.Object{"name": "signal-mcp", "session": b.Session},
		"params": approval.Object{"checkout": b.Checkout, "model": b.Model, "prompt": prompt},
	}
}

type receipt struct {
	id, refusal         string // neither is known until a complete reply has been durably recorded
	reviewURL, runnerID string // optional metadata from the proposal reply, not from status read-back
}

func recordedReceipt(id string, o approval.Object) receipt {
	r := receipt{id: id}
	r.reviewURL, _ = o["review_url"].(string) // checked against local settings before saving or returning it
	if run, _ := o["runner_id"].(string); approval.ValidID(run, "run") {
		r.runnerID = run
	}
	return r
}

func (s *slot) reviewLink(id, raw string) string {
	// Match the exact spelling Beacon emits. No alternate path, escaping, or sign-in code.
	base, pathID, ok := strings.Cut(raw, "/p/")
	if !ok || pathID != id || !approval.ValidID(id, "apr") {
		return ""
	}
	if origin, err := localstate.Load(s.binding.StateDir); err == nil && base == origin.URL() {
		return raw
	}
	return ""
}

func (s *slot) summary() approval.Object {
	r := s.current
	switch {
	case r == nil:
		return approval.Object{"submission": "not_submitted"}
	case r.id != "":
		o := approval.Object{"submission": "recorded", "proposal_id": r.id}
		// The review origin may have changed since the proposal was recorded.
		if link := s.reviewLink(r.id, r.reviewURL); link != "" {
			o["review_url"] = link
		}
		return o
	case r.refusal != "":
		return approval.Object{"submission": "refused", "reason": r.refusal}
	default:
		return approval.Object{"submission": "unknown"}
	}
}

func definiteRefusal(code string) bool {
	return code == "type_disabled" || code == "busy" || code == "model_unavailable"
}

type slot struct {
	binding    Binding
	host       *hostBinding // nil for the original two-tool pilot
	hostDigest string
	current    *receipt
	path       string
	lock       *os.File // held for the stdio lifetime; never unlink the lock file
}

const (
	maxReceipt        = 32 * 1024
	boundReceipt      = 3 // a recorded outcome requires a journal-bound exchange
	legacyHostReceipt = 2
)

var errReceipt = errors.New("pilot receipt is invalid or unavailable")

func validateProposalBinding(b Binding) (Binding, error) {
	if _, err := approval.ParseRequest(b.proposal("prompt", "reason")); err != nil {
		return Binding{}, errors.New("invalid pilot checkout, model or session")
	}
	if !filepath.IsAbs(b.StateDir) {
		return Binding{}, errors.New("pilot state directory must be absolute")
	}
	state, err := localstate.Dir(b.StateDir, false)
	if err != nil || !utf8.ValidString(state) {
		return Binding{}, errors.New("pilot needs a private Beacon state directory")
	}
	b.StateDir = state
	return b, nil
}

func openSlot(b Binding, dir string) (*slot, error) {
	b, err := validateProposalBinding(b)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(dir) {
		return nil, errors.New("pilot receipt directory must be absolute")
	}
	dir, err = localstate.Dir(dir, false)
	if err != nil {
		return nil, errors.New("pilot needs a private receipt directory")
	}
	// Rebinding a session to a different checkout, model or socket must not give it an empty slot.
	key := sha256.Sum256([]byte(b.Session))
	base := filepath.Join(dir, "signal-mcp-"+hex.EncodeToString(key[:]))
	return lockSlot(b, base, nil)
}

func lockSlot(b Binding, base string, host *hostBinding) (*slot, error) {
	lock, err := approval.OpenPrivate(base+".lock", os.O_RDWR|os.O_CREATE)
	if err != nil {
		return nil, errReceipt
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("could not lock the pilot session")
	}
	s := &slot{binding: b, host: host, path: base + ".json", lock: lock}
	if host != nil {
		s.hostDigest = host.receiptDigest()
	}
	if err := s.load(); err != nil {
		lock.Close()
		return nil, err
	}
	return s, nil
}

func (s *slot) checkHostFiles(receipt *os.File) bool {
	if s.host == nil {
		return true
	}
	lock, err := s.lock.Stat()
	if err != nil {
		return false
	}
	var info os.FileInfo
	if receipt != nil {
		info, err = receipt.Stat()
		if err != nil {
			return false
		}
	}
	return hostFilesPrivate(s.host.path, nil, lock, info)
}

func (s *slot) load() error {
	if !s.checkHostFiles(nil) {
		return errReceipt
	}
	f, err := approval.OpenPrivate(s.path, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errReceipt
	}
	defer f.Close()
	if !s.checkHostFiles(f) {
		return errReceipt
	}
	b, err := io.ReadAll(io.LimitReader(f, maxReceipt+1))
	if err != nil || len(b) > maxReceipt {
		return errReceipt
	}
	o, err := approval.ParseObject(b)
	if err != nil || approval.CheckKeys(o, "", "format", "state_dir", "session", "checkout", "model", "proposal_id", "refusal", "review_url", "runner_id", "host_digest", "journal_id") != nil {
		return errReceipt
	}
	format := o["format"]
	digest, hasDigest := o["host_digest"]
	journal, hasJournal := o["journal_id"]
	var matches bool
	if s.host == nil {
		matches = format == int64(1) && !hasDigest && !hasJournal
	} else if digest == s.hostDigest {
		matches = format == int64(boundReceipt) && journal == s.host.paired.Journal ||
			format == int64(legacyHostReceipt) && !hasJournal
	}
	if !matches {
		return errors.New("pilot receipt does not match the host binding")
	}
	if o["state_dir"] != s.binding.StateDir || o["session"] != s.binding.Session ||
		o["checkout"] != s.binding.Checkout || o["model"] != s.binding.Model {
		return errors.New("pilot receipt does not match the launch binding")
	}
	if format == int64(legacyHostReceipt) {
		// An old host ack was not tied to the live journal. Keep the attempt consumed, but
		// expose no metadata from it and never use its ID for read-back.
		s.current = &receipt{}
		return nil
	}
	var r receipt
	_, proposed := o["proposal_id"]
	_, refused := o["refusal"]
	switch {
	case proposed && refused:
		return errReceipt
	case proposed:
		id, _ := o["proposal_id"].(string)
		if !approval.ValidID(id, "apr") {
			return errReceipt
		}
		r = recordedReceipt(id, o)
	case refused:
		r.refusal, _ = o["refusal"].(string)
		if !definiteRefusal(r.refusal) {
			return errReceipt
		}
	}
	// Optional metadata alone never proves that a proposal was accepted.
	s.current = &r
	return nil
}

func (s *slot) save(r receipt) error {
	o := approval.Object{"format": 1, "state_dir": s.binding.StateDir, "session": s.binding.Session,
		"checkout": s.binding.Checkout, "model": s.binding.Model}
	if s.host != nil {
		o["format"], o["host_digest"], o["journal_id"] = boundReceipt, s.hostDigest, s.host.paired.Journal
	}
	if r.id != "" {
		o["proposal_id"] = r.id
		r.reviewURL = s.reviewLink(r.id, r.reviewURL)
		if r.reviewURL != "" {
			o["review_url"] = r.reviewURL
		}
		if r.runnerID != "" {
			o["runner_id"] = r.runnerID
		}
	}
	if r.refusal != "" {
		o["refusal"] = r.refusal
	}
	b, err := json.Marshal(o)
	if err != nil || len(b) > maxReceipt || !s.checkHostFiles(nil) || approval.WritePrivate(s.path, b) != nil {
		return errReceipt
	}
	s.current = &r
	return nil
}
