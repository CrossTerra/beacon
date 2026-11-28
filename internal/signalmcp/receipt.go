package signalmcp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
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
	id, refusal string // neither is known until a complete reply has been durably recorded
}

func (r *receipt) summary() approval.Object {
	switch {
	case r == nil:
		return approval.Object{"submission": "not_submitted"}
	case r.id != "":
		return approval.Object{"submission": "recorded", "proposal_id": r.id}
	case r.refusal != "":
		return approval.Object{"submission": "refused", "reason": r.refusal}
	default:
		return approval.Object{"submission": "unknown"}
	}
}

func definiteRefusal(code string) bool {
	return code == "type_disabled" || code == "busy"
}

type slot struct {
	binding Binding
	current *receipt
	path    string
	lock    *os.File // held for the stdio lifetime; never unlink the lock file
}

const maxReceipt = 32 * 1024

var errReceipt = errors.New("pilot receipt is invalid or unavailable")

func openSlot(b Binding, dir string) (*slot, error) {
	if _, err := approval.ParseRequest(b.proposal("prompt", "reason")); err != nil {
		return nil, errors.New("invalid pilot checkout, model or session")
	}
	if !filepath.IsAbs(b.StateDir) || !filepath.IsAbs(dir) {
		return nil, errors.New("pilot state and receipt directories must be absolute")
	}
	state, err := localstate.Dir(b.StateDir, false)
	if err != nil || !utf8.ValidString(state) {
		return nil, errors.New("pilot needs a private Beacon state directory")
	}
	b.StateDir = state
	dir, err = localstate.Dir(dir, false)
	if err != nil {
		return nil, errors.New("pilot needs a private receipt directory")
	}
	// Rebinding a session to a different checkout, model or socket must not give it an empty slot.
	key := sha256.Sum256([]byte(b.Session))
	base := filepath.Join(dir, "signal-mcp-"+hex.EncodeToString(key[:]))
	lock, err := approval.OpenPrivate(base+".lock", os.O_RDWR|os.O_CREATE)
	if err != nil {
		return nil, errReceipt
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("could not lock the pilot session")
	}
	s := &slot{binding: b, path: base + ".json", lock: lock}
	if err := s.load(); err != nil {
		lock.Close()
		return nil, err
	}
	return s, nil
}

func (s *slot) load() error {
	f, err := approval.OpenPrivate(s.path, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errReceipt
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxReceipt+1))
	if err != nil || len(b) > maxReceipt {
		return errReceipt
	}
	o, err := approval.ParseObject(b)
	if err != nil || o["format"] != int64(1) ||
		approval.CheckKeys(o, "", "format", "state_dir", "session", "checkout", "model", "proposal_id", "refusal") != nil {
		return errReceipt
	}
	if o["state_dir"] != s.binding.StateDir || o["session"] != s.binding.Session ||
		o["checkout"] != s.binding.Checkout || o["model"] != s.binding.Model {
		return errors.New("pilot receipt does not match the launch binding")
	}
	r := &receipt{}
	switch {
	case len(o) == 5: // no outcome is known
	case len(o) == 6:
		r.id, _ = o["proposal_id"].(string)
		r.refusal, _ = o["refusal"].(string)
		if !approval.ValidID(r.id, "apr") && !definiteRefusal(r.refusal) {
			return errReceipt
		}
	default:
		return errReceipt
	}
	s.current = r
	return nil
}

func (s *slot) save(r receipt) error {
	o := approval.Object{"format": 1, "state_dir": s.binding.StateDir, "session": s.binding.Session,
		"checkout": s.binding.Checkout, "model": s.binding.Model}
	if r.id != "" {
		o["proposal_id"] = r.id
	}
	if r.refusal != "" {
		o["refusal"] = r.refusal
	}
	b, err := json.Marshal(o)
	if err != nil || len(b) > maxReceipt || approval.WritePrivate(s.path, b) != nil {
		return errReceipt
	}
	s.current = &r
	return nil
}
