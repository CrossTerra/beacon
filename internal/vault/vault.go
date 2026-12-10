// Package vault is the unattended KeePass vault. There is no master password.
package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/tobischo/gokeepasslib/v3"
	"github.com/tobischo/gokeepasslib/v3/wrappers"
	"golang.org/x/sys/unix"
)

const (
	dbName  = "unattended.kdbx"
	keyName = "unattended.keyx"
	keyRef  = "unattended.secret-service"
	// 64 MiB, stored as KeePass does: bytes. The library passes Memory/1024 to Argon2.
	kdfMemory     = 64 << 20
	kdfIterations = 2
)

var (
	ErrConflict   = errors.New("vault_conflict")
	ErrAmbiguous  = errors.New("vault_ambiguous")
	ErrUnreadable = errors.New("vault_unreadable")
	ErrExists     = errors.New("vault already exists")
	ErrPartial    = errors.New("incomplete unattended vault: a key exists but unattended.kdbx is missing; restore the matching database before setup")
	ErrLocked     = errors.New("vault_locked")
	ErrKeyMissing = errors.New("vault_key_missing")
)

// Binding identifies one credential. A secret is never taken from a proposal.
type Binding struct {
	Service   string
	Origin    string
	Account   string
	Workspace string
	Use       string
}

// Create writes a new KDBX 4 database and a 0600 key file. It never replaces an existing key file or
// database: both are published with link, which fails if the name is already there.
func Create(dir string) error {
	return create(context.Background(), dir, nil)
}

type saveSessionKey func(context.Context, string, []byte) (bool, error)

// Setup chooses a key store once, before creating the database. Check that a preexisting pair opens;
// having two files on disk doesn't prove the Secret Service item still exists or the key matches.
// Cancellation stops first setup before the file-key link, not after the key has been committed.
func Setup(ctx context.Context, dir string) error {
	if err := create(ctx, dir, saveKeyToSession); !errors.Is(err, ErrExists) {
		return err
	}
	key, err := readKeyFile(dir)
	if err != nil {
		return err
	}
	defer clear(key)
	body, _, err := readDB(dir)
	if err != nil {
		return err
	}
	if _, err := decode(body, key); err != nil {
		return err
	}
	return ErrExists
}

func KeyStore(dir string) string {
	if _, err := approval.CheckPrivate(filepath.Join(dir, keyRef), 0o600); err == nil {
		return "Secret Service"
	}
	return filepath.Join(dir, keyName)
}

func create(ctx context.Context, dir string, saveKey saveSessionKey) error {
	if err := approval.PrivateDir(dir); err != nil {
		return err
	}
	lock, err := lockDatabase(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := existingVault(dir); err != nil {
		return err
	}
	key := make([]byte, 32)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	xmlKey, err := keyFile(key)
	if err != nil {
		return err
	}
	defer clear(xmlKey)
	db, err := newDB(xmlKey)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := gokeepasslib.NewEncoder(&buf).Encode(db); err != nil {
		return err
	}
	name := keyName
	var id [16]byte
	if saveKey != nil {
		if _, err := rand.Read(id[:]); err != nil {
			return err
		}
		stored, err := saveKey(ctx, hex.EncodeToString(id[:]), xmlKey)
		if err != nil {
			return err
		}
		if stored {
			name = keyRef
		}
	}
	if name == keyRef {
		// Secret Service confirmed storage, so publish the reference even if the caller stopped.
		err = publishExclusive(dir, name, []byte(hex.EncodeToString(id[:])))
	} else {
		err = publishKeyFile(ctx, dir, xmlKey)
	}
	if err == nil {
		// Finish without consulting the caller again. Keep the key even if publication fails:
		// the database may already have been linked.
		err = publishExclusive(dir, dbName, buf.Bytes())
	}
	if errors.Is(err, ErrExists) { // a file appeared after the preflight
		return ErrConflict
	}
	return err
}

func existingVault(dir string) error {
	var present [3]bool
	for i, name := range []string{dbName, keyName, keyRef} {
		if _, err := approval.CheckPrivate(filepath.Join(dir, name), 0o600); err == nil {
			present[i] = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	db, key, ref := present[0], present[1], present[2]
	switch {
	case key && ref:
		return ErrAmbiguous
	case db && !key && !ref:
		return ErrKeyMissing
	case !db && (key || ref):
		return ErrPartial
	case db:
		return ErrExists
	default:
		return nil
	}
}

// Put stores one secret. If the file changed and the target entry is unchanged, it re-reads and retries
// once. A changed target entry, or a second conflict, writes nothing.
func Put(dir string, b Binding, secret string) error {
	return put(dir, b, secret, false, false, nil)
}

// PutDistinct reserves the credential for this binding in the same database snapshot that is committed.
func PutDistinct(dir string, b Binding, secret string) error {
	return put(dir, b, secret, false, true, nil)
}

var ErrCredentialReused = errors.New("credential_reused")

// PutMissing is for cutover. Do not overwrite an entry concurrently saved by KeePassXC.
func PutMissing(dir string, b Binding, secret string) error {
	return put(dir, b, secret, true, false, nil)
}

func put(dir string, b Binding, secret string, onlyMissing, distinct bool, retryBase *[32]byte) error {
	if b.Service == assistantService {
		return ErrConflict // written only by a pairing commit
	}
	key, err := readKeyFile(dir)
	if err != nil {
		return err
	}
	defer clear(key)
	body, info, err := readDB(dir)
	if err != nil {
		return err
	}
	base := sha256.Sum256(body)
	db, err := decode(body, key)
	if err != nil {
		return ErrUnreadable
	}
	if err := db.UnlockProtectedEntries(); err != nil {
		return err
	}
	group := beaconGroup(db)
	if b.Service == "google-actions" {
		if !onlyMissing {
			return ErrConflict
		}
		if _, err := googleActionEntry(group, b); !errors.Is(err, os.ErrNotExist) {
			return ErrConflict
		}
	}
	matches := find(group, b)
	if len(matches) > 1 {
		return ErrAmbiguous
	}
	var before [32]byte // zero means the entry didn't exist
	if len(matches) == 1 {
		if duplicateEntryFields(matches[0]) {
			return ErrAmbiguous
		}
		entry, err := xml.Marshal(matches[0])
		if err != nil {
			return ErrUnreadable
		}
		before = sha256.Sum256(entry)
		clear(entry)
	}
	if retryBase != nil && before != *retryBase {
		return ErrConflict
	}
	if distinct {
		var except *gokeepasslib.Entry
		if len(matches) == 1 {
			except = matches[0]
		}
		if containsPassword(db.Content.Root.Groups, []byte(secret), except) {
			return ErrCredentialReused
		}
	}
	if len(matches) == 1 {
		if onlyMissing || matches[0].Get(pairCommit) != nil {
			return ErrConflict
		}
		setPassword(matches[0], secret)
	} else {
		group.Entries = append(group.Entries, newBoundEntry(b, secret))
	}
	if err := db.LockProtectedEntries(); err != nil {
		return err
	}
	if err := save(dir, db, base, info); errors.Is(err, errBaseChanged) {
		if retryBase == nil {
			return put(dir, b, secret, onlyMissing, distinct, &before)
		}
		return ErrConflict
	} else {
		return err
	}
}

// ExportKey writes a private, exclusive copy for KeePassXC. A key is never printed.
func ExportKey(dir, dest string) error {
	key, err := readKeyFile(dir)
	if err != nil {
		return err
	}
	defer clear(key)
	return publishExclusive(filepath.Dir(dest), filepath.Base(dest), key)
}

// Get returns the secret for a generic binding. Reserved slots require their dedicated readers.
// Multiple matches or repeated fields in the matched entry are ambiguous.
func Get(dir string, b Binding) (string, error) {
	if b.Service == attentionService || b.Service == assistantService {
		return "", ErrConflict // dedicated readers only
	}
	key, err := readKeyFile(dir)
	if err != nil {
		return "", err
	}
	defer clear(key)
	body, _, err := readDB(dir)
	if err != nil {
		return "", err
	}
	db, err := decode(body, key)
	if err != nil {
		return "", ErrUnreadable
	}
	if err := db.UnlockProtectedEntries(); err != nil {
		return "", err
	}
	matches := find(beaconGroup(db), b)
	if len(matches) == 0 {
		return "", os.ErrNotExist
	}
	if len(matches) > 1 || duplicateEntryFields(matches[0]) {
		return "", ErrAmbiguous
	}
	if matches[0].Get(pairCommit) != nil {
		return "", ErrConflict // paired slots are never exposed by the legacy single-slot reader
	}
	return matches[0].GetPassword(), nil
}

// Contains searches the unattended vault before accepting a write token, even when a collector entry or
// an edited KeePassXC entry has a different binding. An unreadable vault is not evidence of absence.
func Contains(dir string, secret []byte) (bool, error) {
	body, _, err := readDB(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	key, err := readKeyFile(dir)
	if err != nil {
		return false, err
	}
	defer clear(key)
	db, err := decode(body, key)
	if err != nil {
		return false, ErrUnreadable
	}
	if err := db.UnlockProtectedEntries(); err != nil {
		return false, err
	}
	return containsPassword(db.Content.Root.Groups, secret, nil), nil
}

func containsPassword(groups []gokeepasslib.Group, secret []byte, except *gokeepasslib.Entry) bool {
	for _, g := range groups {
		for i := range g.Entries {
			e := &g.Entries[i]
			if e != except && subtle.ConstantTimeCompare(secret, []byte(e.GetPassword())) == 1 {
				return true
			}
		}
		if containsPassword(g.Groups, secret, except) {
			return true
		}
	}
	return false
}

func setPassword(e *gokeepasslib.Entry, secret string) {
	if i := e.GetPasswordIndex(); i >= 0 {
		e.Values[i].Value.Content = secret
		e.Values[i].Value.Protected = wrappers.NewBoolWrapper(true)
		return
	}
	e.Values = append(e.Values, protectedPassword(secret))
}

func protectedPassword(secret string) gokeepasslib.ValueData {
	return gokeepasslib.ValueData{Key: "Password", Value: gokeepasslib.V{Content: secret, Protected: wrappers.NewBoolWrapper(true)}}
}

func entryValue(name, value string) gokeepasslib.ValueData {
	return gokeepasslib.ValueData{Key: name, Value: gokeepasslib.V{Content: value}}
}

func newBoundEntry(b Binding, secret string) gokeepasslib.Entry {
	e := gokeepasslib.NewEntry()
	e.Values = append(e.Values, entryValue("Title", b.Service), protectedPassword(secret),
		entryValue("beacon.service", b.Service), entryValue("beacon.origin", b.Origin),
		entryValue("beacon.account", b.Account), entryValue("beacon.use", b.Use))
	if b.Workspace != "" {
		e.Values = append(e.Values, entryValue("beacon.workspace", b.Workspace))
	}
	return e
}

func beaconGroup(db *gokeepasslib.Database) *gokeepasslib.Group {
	root := &db.Content.Root.Groups[0]
	for i := range root.Groups {
		if root.Groups[i].Name == "Beacon" {
			return &root.Groups[i]
		}
	}
	g := gokeepasslib.NewGroup()
	g.Name = "Beacon"
	root.Groups = append(root.Groups, g)
	return &root.Groups[len(root.Groups)-1]
}

func find(g *gokeepasslib.Group, b Binding) []*gokeepasslib.Entry {
	var out []*gokeepasslib.Entry
	for i := range g.Entries {
		e := &g.Entries[i]
		if matchesBinding(e, b) {
			out = append(out, e)
		}
	}
	return out
}

func matchesBinding(e *gokeepasslib.Entry, b Binding) bool {
	return e.GetContent("beacon.service") == b.Service && e.GetContent("beacon.origin") == b.Origin &&
		e.GetContent("beacon.account") == b.Account && e.GetContent("beacon.workspace") == b.Workspace &&
		e.GetContent("beacon.use") == b.Use
}

func newDB(key []byte) (*gokeepasslib.Database, error) {
	db := gokeepasslib.NewDatabase(gokeepasslib.WithDatabaseKDBXVersion4())
	db.Header.FileHeaders.CipherID = append([]byte(nil), gokeepasslib.CipherChaCha20...)
	kdf := db.Header.FileHeaders.KdfParameters
	kdf.UUID = append([]byte(nil), gokeepasslib.KdfArgon2id...)
	kdf.Memory = kdfMemory
	kdf.Iterations = kdfIterations
	kdf.Parallelism = 2
	kdf.Version = 0x13
	cred, err := gokeepasslib.NewKeyDataCredentials(key)
	if err != nil {
		return nil, err
	}
	db.Credentials = cred
	if err := db.LockProtectedEntries(); err != nil && db.Content != nil {
		return nil, err
	}
	return db, nil
}

func decode(body, key []byte) (*gokeepasslib.Database, error) {
	db := gokeepasslib.NewDatabase()
	cred, err := gokeepasslib.NewKeyDataCredentials(key)
	if err != nil {
		return nil, err
	}
	db.Credentials = cred
	if err := gokeepasslib.NewDecoder(bytes.NewReader(body)).Decode(db); err != nil || db.Content == nil || len(db.Content.Root.Groups) == 0 {
		return nil, ErrUnreadable
	}
	return db, nil
}

// beforeReplace lets a test save an external edit after our candidate was written and synced.
var beforeReplace func()

// afterRename lets a test change the file after it is published and before the read-back.
var afterRename func(path string)

var errBaseChanged = errors.New("vault changed before replace")

// The existing init lock also serializes the final check and publication by Beacon writers.
// External editors do not participate; keep the on-disk stale-base check as well.
func lockDatabase(dir string) (*os.File, error) {
	f, err := approval.OpenPrivate(filepath.Join(dir, "unattended.init.lock"), os.O_RDWR|os.O_CREATE)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrConflict
		}
		return nil, err
	}
	return f, nil
}

func save(dir string, db *gokeepasslib.Database, base [32]byte, initial os.FileInfo) error {
	return saveChecked(dir, db, base, initial, nil, nil)
}

func saveChecked(dir string, db *gokeepasslib.Database, base [32]byte, initial os.FileInfo, check, renamed func() error) error {
	// An encrypted candidate can survive an interruption. Never reuse the outer IV across versions.
	iv := make([]byte, len(db.Header.FileHeaders.EncryptionIV))
	if _, err := rand.Read(iv); err != nil {
		return err
	}
	db.Header.FileHeaders.EncryptionIV = iv
	var buf bytes.Buffer
	if err := gokeepasslib.NewEncoder(&buf).Encode(db); err != nil {
		return err
	}
	lock, err := lockDatabase(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	return replacePrivate(dir, dbName, buf.Bytes(), func(string) error {
		if beforeReplace != nil {
			beforeReplace()
		}
		if check != nil {
			if err := check(); err != nil {
				return err
			}
		}
		return checkDatabaseBase(dir, base, initial)
	}, renamed)
}

func checkDatabaseBase(dir string, base [32]byte, initial os.FileInfo) error {
	current, info, err := readDB(dir)
	if err != nil || !os.SameFile(initial, info) || sha256.Sum256(current) != base {
		return errBaseChanged
	}
	// A rename during readDB leaves the file descriptor on the old inode. Check the path again.
	latest, err := approval.CheckPrivate(filepath.Join(dir, dbName), 0o600)
	if err != nil || !os.SameFile(info, latest) || info.Size() != latest.Size() || !info.ModTime().Equal(latest.ModTime()) {
		return errBaseChanged
	}
	return nil
}

func readDB(dir string) ([]byte, os.FileInfo, error) {
	f, err := approval.OpenPrivate(filepath.Join(dir, dbName), os.O_RDONLY)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	body, err := io.ReadAll(f)
	return body, info, err
}

func readKeyFile(dir string) ([]byte, error) {
	ref, err := readSmallKey(filepath.Join(dir, keyRef))
	if err == nil {
		if id, err := hex.DecodeString(string(ref)); err != nil || len(id) != 16 {
			return nil, ErrUnreadable
		}
		return loadSessionKey(string(ref))
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := readSmallKey(filepath.Join(dir, keyName))
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Lstat(filepath.Join(dir, dbName)); !errors.Is(statErr, os.ErrNotExist) {
			return nil, ErrKeyMissing
		}
	}
	return key, err
}

func readSmallKey(path string) ([]byte, error) {
	const limit = 4096
	f, err := approval.OpenPrivate(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		clear(b)
		return nil, ErrUnreadable
	}
	return b, nil
}

// beforeKeyLink lets a test cancel after the key file has been staged and synced.
var beforeKeyLink func(staged string)

func publishKeyFile(ctx context.Context, dir string, body []byte) error {
	return publish(dir, keyName, body, excludeFromBackup, func(staged string) error {
		if beforeKeyLink != nil {
			beforeKeyLink(staged)
		}
		return ctx.Err()
	})
}

func keyFile(raw []byte) ([]byte, error) {
	sum := sha256.Sum256(raw)
	type data struct {
		XMLName xml.Name `xml:"KeyFile"`
		Meta    struct {
			Version string `xml:"Version"`
		} `xml:"Meta"`
		Key struct {
			Data struct {
				Hash  string `xml:"Hash,attr"`
				Value string `xml:",chardata"`
			} `xml:"Data"`
		} `xml:"Key"`
	}
	var doc data
	doc.Meta.Version = "2.0"
	doc.Key.Data.Hash = fmt.Sprintf("%X", sum[:4])
	doc.Key.Data.Value = hex.EncodeToString(raw)
	body, err := xml.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), body...), nil
}

// publishExclusive links the file into place. Link fails if the name exists, including as a symlink,
// so Create cannot replace a key file or database.
func publishExclusive(dir, name string, body []byte) error {
	return publish(dir, name, body, nil, nil)
}

func publish(dir, name string, body []byte, prepare, check func(string) error) error {
	path := filepath.Join(dir, name)
	tmp, err := os.CreateTemp(dir, "."+name+"-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if prepare != nil {
		if err := prepare(tmp.Name()); err != nil {
			tmp.Close()
			return err
		}
	}
	if err := writeTemp(tmp, body); err != nil {
		return err
	}
	if check != nil {
		if err := check(tmp.Name()); err != nil {
			return err
		}
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrExists
		}
		return err
	}
	if afterRename != nil {
		afterRename(path)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(written, body) {
		return ErrConflict
	}
	return syncDir(dir)
}

func writeTemp(tmp *os.File, body []byte) error {
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return err
	}
	if err := approval.SyncPrivateFile(tmp); err != nil {
		tmp.Close()
		return err
	}
	return tmp.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return unix.Fsync(int(d.Fd()))
}

func writePrivate(dir, name string, body []byte) error {
	return replacePrivate(dir, name, body, nil, nil)
}

func replacePrivate(dir, name string, body []byte, check func(string) error, renamed func() error) error {
	path := filepath.Join(dir, name)
	tmp, err := os.CreateTemp(dir, "."+name+"-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := writeTemp(tmp, body); err != nil {
		return err
	}
	if check != nil {
		if err := check(path); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if afterRename != nil {
		afterRename(path)
	}
	if renamed != nil {
		if err := renamed(); err != nil {
			return err // the rename may already be durable; do not roll it back
		}
	}
	f, err := approval.OpenPrivate(path, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	written, err := io.ReadAll(io.LimitReader(f, int64(len(body))+1))
	if err != nil {
		return err
	}
	if !bytes.Equal(written, body) {
		return ErrConflict
	}
	return approval.FlushDirectory(dir)
}
