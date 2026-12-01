package review

import (
	"cmp"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"golang.org/x/sys/unix"
)

const (
	sessionsFile       = "review-sessions.json"
	sessionFileVersion = 1
	maxSessionFile     = 192 << 10
)

// The v1 file holds only these records. In particular, the cookie and the
// HMAC key used for its form token are not present in the file.
type sessionRecord struct {
	Hash       string            `json:"hash"`
	Kind       sessionKind       `json:"kind"`
	Credential []byte            `json:"credential_id,omitempty"`
	Origin     string            `json:"origin"`
	Browser    string            `json:"browser"`
	Created    time.Time         `json:"created"`
	Used       time.Time         `json:"last_used"`
	Expires    time.Time         `json:"expires"`
	Assertion  *sessionAssertion `json:"last_assertion,omitempty"`
}

type sessionAssertion struct {
	At     time.Time `json:"at"`
	Window int64     `json:"window,omitempty"` // guards timestamp ties and backward wall-clock jumps
}

func (rec sessionRecord) deadline() time.Time {
	if rec.Kind == viaPasskey {
		return minTime(rec.Expires, rec.Created.Add(passkeyMaxLife))
	}
	return rec.Expires
}

type sessionFile struct {
	Version int             `json:"version"`
	Entries []sessionRecord `json:"sessions"`
}

var errSessionFile = errors.New("review session store unavailable")

func readSessionFile(dir string) (map[string]session, error) {
	active := make(map[string]session)
	f, err := approval.OpenPrivate(filepath.Join(dir, sessionsFile), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return active, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSessionFile+1))
	if err != nil || len(b) > maxSessionFile {
		return nil, errSessionFile
	}
	obj, err := approval.ParseObject(b) // reject duplicates, trailing data and malformed Unicode
	if err != nil || approval.CheckKeys(obj, "", "version", "sessions") != nil {
		return nil, errSessionFile
	}
	rows, ok := obj["sessions"].([]any)
	if !ok || len(rows) > maxSessions {
		return nil, errSessionFile
	}
	var data sessionFile
	if json.Unmarshal(b, &data) != nil || data.Version != sessionFileVersion {
		return nil, errSessionFile
	}
	for i, rec := range data.Entries {
		row, ok := rows[i].(approval.Object)
		if !ok || approval.CheckKeys(row, "", "hash", "kind", "credential_id", "origin", "browser", "created", "last_used", "expires", "last_assertion") != nil || !validSessionRecord(rec) {
			return nil, errSessionFile
		}
		if raw, present := row["last_assertion"]; present {
			a, ok := raw.(approval.Object)
			if !ok || approval.CheckKeys(a, "", "at", "window") != nil || rec.Assertion == nil {
				return nil, errSessionFile
			}
		}
		if rec.Assertion != nil && (rec.Kind != viaPasskey || rec.Assertion.Window < 0 || rec.Assertion.At.IsZero() ||
			rec.Assertion.At.Before(rec.Created) || !rec.Assertion.At.Before(rec.deadline())) {
			return nil, errSessionFile
		}
		if _, exists := active[rec.Hash]; exists {
			return nil, errSessionFile
		}
		active[rec.Hash] = session{sessionRecord: rec}
	}
	return active, nil
}

func validSessionRecord(rec sessionRecord) bool {
	if rawToken(rec.Hash) == nil || !approval.ValidOriginURL(rec.Origin) || !validBrowserLabel(rec.Browser) ||
		rec.Created.IsZero() || rec.Used.Before(rec.Created) || !rec.Used.Before(rec.Expires) {
		return false
	}
	switch rec.Kind {
	case viaOpen:
		return rec.Credential == nil && rec.Expires.Equal(rec.Created.Add(sessionLife))
	case viaPasskey:
		return len(rec.Credential) > 0 && len(rec.Credential) <= 1023 &&
			!rec.Expires.Before(rec.Created.Add(passkeyLife)) && !rec.Expires.Add(-passkeyLife).Truncate(time.Minute).After(rec.Used)
	default:
		return false
	}
}

func sessionOrder(a, b sessionRecord) int {
	if n := a.Used.Compare(b.Used); n != 0 {
		return n
	}
	if n := a.Created.Compare(b.Created); n != 0 {
		return n
	}
	return cmp.Compare(a.Hash, b.Hash)
}

// ForgetSessions is the offline revocation path. The caller must hold the
// service instance lock. The live site also uses it to discard its store.
func ForgetSessions(dir string) error {
	if dir == "" {
		return errSessionFile
	}
	path := filepath.Join(dir, sessionsFile)
	if err := unix.Unlink(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		// E.g. the directory is no longer writable, but we still own the file.
		// Make the existing inode unloadable; never open a link or special file.
		f, err := approval.OpenPrivate(path, os.O_RDONLY)
		if err != nil {
			return errSessionFile
		}
		defer f.Close()
		if f.Chmod(0) != nil || approval.SyncPrivateFile(f) != nil {
			return errSessionFile
		}
		return nil
	}
	// Even after ENOENT, a prior unlink may not have made it to disk yet.
	if approval.FlushDirectory(dir) != nil {
		return errSessionFile
	}
	return nil
}

func (s *Site) loadSessions(dir string) {
	active, err := readSessionFile(dir)
	if err != nil {
		s.logSessionEvent("review_sessions_invalid")
		return
	}
	s.sessions.active = active
	for _, sess := range active {
		if sess.Origin == s.origin.URL() {
			s.sessions.clock.seen = maxTime(s.sessions.clock.seen, sess.Used)
			if sess.Assertion != nil {
				s.sessions.clock.seen = maxTime(s.sessions.clock.seen, sess.Assertion.At)
			}
		}
	}
	at := s.sessions.clock.at(s.now())
	changed := s.pruneSessionsLocked(at)
	bound, err := s.pruneCredentialsLocked()
	if err != nil {
		s.logSessionEvent("review_sessions_credential_unavailable")
	}
	for oldest, count := s.oldestSessionLocked(true); count > maxOpenSessions; oldest, count = s.oldestSessionLocked(true) {
		delete(active, oldest.Hash)
		changed = true
	}
	if changed || bound {
		s.persistSessionsLocked()
	}
}

func (s *Site) logSessionEvent(event string) {
	if s.sessionLog != nil {
		s.sessionLog.Print(event)
	}
}

// With sessions.mu held, publish the entire map or fail closed. If the write
// fails, discard ALL live sessions and try to unlink the old file durably.
// Never acknowledge durable revocation if neither publication nor unlink syncs.
// 'saved' means this exact set survived; 'revoked' also allows the empty fallback.
func (s *Site) persistSessionsLocked() (saved, revoked bool) {
	if s.closing {
		return false, false // a replacement service may already own the file
	}
	if s.writeSessionsLocked() {
		return true, true
	}
	clear(s.sessions.active)
	s.logSessionEvent("review_sessions_write_failed")
	return false, s.state != "" && ForgetSessions(s.state) == nil
}

// Both writers use the current live set under sessions.mu. Only the authority
// writer can clear or invalidate it on failure.
func (s *Site) writeSessionsLocked() bool {
	if s.closing || s.state == "" {
		return false
	}
	data := sessionFile{Version: sessionFileVersion, Entries: make([]sessionRecord, 0, len(s.sessions.active))}
	for _, sess := range s.sessions.active {
		data.Entries = append(data.Entries, sess.sessionRecord)
	}
	slices.SortFunc(data.Entries, sessionOrder)
	body, err := json.Marshal(data)
	if err != nil || len(body)+1 > maxSessionFile || approval.WritePrivate(filepath.Join(s.state, sessionsFile), append(body, '\n')) != nil {
		return false
	}
	s.sessions.usedDirty = false
	return true
}

func (s *Site) pruneSessionsLocked(at time.Time) bool {
	changed := false
	for hash, sess := range s.sessions.active {
		if sess.Origin != s.origin.URL() || !at.Before(sess.deadline()) {
			delete(s.sessions.active, hash)
			changed = true
		}
	}
	return changed
}

// One read for the whole list. A failed read is not a revocation, even if the
// passkey file is missing while the journal still says it is enrolled.
func (s *Site) pruneCredentialsLocked() (bool, error) {
	var credential []byte
	read, changed := false, false
	for hash, sess := range s.sessions.active {
		if sess.Kind != viaPasskey {
			continue
		}
		if !read {
			var err error
			credential, err = s.enrolledSessionCredential()
			if err != nil {
				return false, err
			}
			read = true
		}
		if subtle.ConstantTimeCompare(sess.Credential, credential) != 1 {
			delete(s.sessions.active, hash)
			changed = true
		}
	}
	return changed, nil
}
