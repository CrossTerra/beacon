package signalmcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/attention"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/vault"
)

const hostSlot = "local-session-host"

var (
	errHostPins       = errors.New("local session needs a valid private host binding")
	errHostState      = errors.New("local session read scope does not match an unambiguous paired Beacon state")
	errHostActivation = errors.New("local session needs an active, unambiguous paired Signal connection")
	errHostReader     = errors.New("local session reader changed during the read")
)

type hostBinding struct {
	proposal              Binding
	scope                 attention.Binding
	reader                *attention.Client
	path                  string // canonical binding file and slot location
	inputPath, inputState string // keep the supplied spellings to detect retargeted ancestors
	bindingDir, stateDir  os.FileInfo
	pins                  [32]byte
	paired                localstate.SignalPreparation
}

// ServeHost serves the combined local catalog, or only the reader for one pinned thread.
// It verifies activation before opening the slot. The directory, not any editable pin, names
// the slot; a changed binding encounters the same receipt and cannot use or reset it.
func ServeHost(ctx context.Context, in io.Reader, out io.Writer, path string, attentionOnly bool) error {
	h, err := loadHostBinding(path, attentionOnly)
	if err != nil {
		return err
	}
	if !h.active(ctx) {
		return errHostActivation
	}
	s, err := lockSlot(h.proposal, hostSlotBase(h.path), h)
	if err != nil {
		return err
	}
	defer s.lock.Close()
	return (&server{slot: s, attentionOnly: attentionOnly}).serve(ctx, in, out)
}

// HostEgress validates the nonsecret binding, never opening a vault, slot file or socket.
func HostEgress(path string, attentionOnly bool) (egress.Host, error) {
	h, err := loadHostBinding(path, attentionOnly)
	if err != nil {
		return egress.Host{}, err
	}
	return attention.Egress(h.scope.Origin)
}

func loadHostBinding(path string, attentionOnly bool) (*hostBinding, error) {
	if !filepath.IsAbs(path) || !utf8.ValidString(path) || filepath.Base(path) == hostSlot+".json" || filepath.Base(path) == hostSlot+".lock" {
		return nil, errHostPins
	}
	dir, err := localstate.Dir(filepath.Dir(path), false)
	if err != nil {
		return nil, errHostPins
	}
	bindingDir, err := approval.CheckPrivate(dir, os.ModeDir|0o700)
	if err != nil {
		return nil, errHostPins
	}
	resolvedPath := filepath.Join(dir, filepath.Base(path))
	o, pins, err := readHostPins(resolvedPath, path)
	if err != nil || o["format"] != int64(1) || approval.CheckKeys(o, "", "format", "state_dir", "session", "checkout", "model", "read_scope") != nil {
		return nil, errHostPins
	}
	inputState := pin[string](o, "state_dir")
	b, err := validateProposalBinding(Binding{
		StateDir: inputState, Checkout: pin[string](o, "checkout"),
		Model: pin[string](o, "model"), Session: pin[string](o, "session"),
	})
	if err != nil || b.Session == "" {
		return nil, errHostPins
	}
	stateDir, err := approval.CheckPrivate(b.StateDir, os.ModeDir|0o700)
	// Different spellings can still name the same directory, including on case-insensitive filesystems.
	if err != nil || os.SameFile(bindingDir, stateDir) {
		return nil, errHostPins
	}
	scope, err := parseReadScope(pin[approval.Object](o, "read_scope"))
	if err != nil {
		return nil, err
	}
	if attentionOnly && len(scope.Threads) != 1 {
		return nil, errors.New("local inference requires a host binding with exactly one Signal thread")
	}
	reader, err := attention.New(scope)
	if err != nil {
		return nil, errHostPins
	}
	h := &hostBinding{proposal: b, scope: scope, reader: reader, path: resolvedPath, pins: pins,
		inputPath: path, inputState: inputState, bindingDir: bindingDir, stateDir: stateDir}
	h.paired, err = h.localPair()
	if err != nil {
		return nil, err
	}
	if !h.pathsUnchanged() {
		return nil, errHostPins
	}
	return h, nil
}

func readHostPins(path, supplied string) (approval.Object, [32]byte, error) {
	var zero [32]byte
	if _, err := approval.CheckPrivate(filepath.Dir(path), os.ModeDir|0o700); err != nil {
		return nil, zero, errHostPins
	}
	if !hostFilesPrivate(path, nil, nil, nil) {
		return nil, zero, errHostPins
	}
	f, err := approval.OpenPrivate(path, os.O_RDONLY)
	if err != nil {
		return nil, zero, errHostPins
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !samePrivatePath(supplied, 0o600, info) || !hostFilesPrivate(path, info, nil, nil) {
		return nil, zero, errHostPins
	}
	const maxBinding = 128 << 10
	b, err := io.ReadAll(io.LimitReader(f, maxBinding+1))
	if err != nil || len(b) > maxBinding {
		return nil, zero, errHostPins
	}
	o, err := approval.ParseObject(b) // exact keys, no duplicate fields, malformed Unicode or trailing JSON
	if err != nil {
		return nil, zero, errHostPins
	}
	canonical, err := approval.Canonical(o)
	if err != nil {
		return nil, zero, errHostPins
	}
	return o, sha256.Sum256(canonical), nil
}

func hostSlotBase(bindingPath string) string {
	return filepath.Join(filepath.Dir(bindingPath), hostSlot)
}

// Compare inode identities, not spellings: on some filesystems different names can open the same
// file with a link count of one. Also check that any descriptor we used still belongs to its path.
// This is metadata-only so egress need not open any slot file (or take the slot lock).
func hostFilesPrivate(bindingPath string, binding, lock, receipt os.FileInfo) bool {
	base := hostSlotBase(bindingPath)
	files := [...]struct {
		path   string
		opened os.FileInfo
	}{{bindingPath, binding}, {base + ".lock", lock}, {base + ".json", receipt}}
	var seen [len(files)]os.FileInfo
	for i, f := range files {
		info, err := approval.CheckPrivate(f.path, 0o600)
		if i != 0 && f.opened == nil && errors.Is(err, os.ErrNotExist) {
			continue // the lock and receipt need not exist yet
		}
		if err != nil || f.opened != nil && !os.SameFile(info, f.opened) {
			return false
		}
		for _, other := range seen[:i] {
			if other != nil && os.SameFile(info, other) {
				return false
			}
		}
		seen[i] = info
	}
	return true
}

func (h *hostBinding) receiptDigest() string {
	activation := h.paired.Pair().Activation // digest of the nonsecret paired state, including the journal ID
	digest := sha256.Sum256(append(h.pins[:], activation[:]...))
	return hex.EncodeToString(digest[:])
}

func pin[T any](o approval.Object, name string) T {
	v, _ := o[name].(T)
	return v
}

func parseReadScope(o approval.Object) (attention.Binding, error) {
	if approval.CheckKeys(o, "", "origin", "reader_id", "person_id", "handle", "collector_id", "threads", "sources") != nil {
		return attention.Binding{}, errHostPins
	}
	b := attention.Binding{
		Origin: pin[string](o, "origin"), ReaderID: pin[string](o, "reader_id"), HumanID: pin[string](o, "person_id"),
		HumanHandle: pin[string](o, "handle"), CollectorID: pin[string](o, "collector_id"),
		Sources: map[string]attention.CoverageRequirement{},
	}
	sources := pin[approval.Object](o, "sources")
	for _, v := range pin[[]any](o, "threads") {
		p, ok := v.(approval.Object)
		if !ok || approval.CheckKeys(p, "", "id", "number", "subject", "label", "source") != nil {
			return attention.Binding{}, errHostPins
		}
		t := attention.WorkThread{ID: pin[string](p, "id"), Number: pin[int64](p, "number"), Subject: pin[string](p, "subject"),
			Label: pin[string](p, "label"), Source: pin[string](p, "source")}
		if len(t.Label) > 200 || strings.ContainsFunc(t.Label, unicode.IsControl) {
			return attention.Binding{}, errHostPins
		}
		switch sources[t.Source] {
		case "no_channel_reach":
			b.Sources[t.Source] = attention.NoChannelReach
		case "require_channel_reach":
			b.Sources[t.Source] = attention.RequireChannelReach
		default:
			return attention.Binding{}, errHostPins
		}
		b.Threads = append(b.Threads, t)
	}
	if len(sources) != len(b.Sources) { // no unused or alternative source pins
		return attention.Binding{}, errHostPins
	}
	return b, nil
}

func (h *hostBinding) localPair() (localstate.SignalPreparation, error) {
	dir, b := h.proposal.StateDir, h.scope
	p, err := localstate.LoadSignalPreparation(dir)
	if err != nil || p == nil || p.Origin != b.Origin || p.Person != b.HumanID || p.Handle != b.HumanHandle ||
		p.CollectorActor != b.CollectorID || p.ApprovalActor == b.ReaderID || p.CheckInstance(dir) != nil {
		return localstate.SignalPreparation{}, errHostState
	}
	// Only the paired state records a collector actor. Refuse competing local bindings and keep
	// this check vault-free for egress; the preparation alone is not activation.
	if _, err := os.Lstat(filepath.Join(dir, "config.yaml")); !errors.Is(err, os.ErrNotExist) {
		return localstate.SignalPreparation{}, errHostState
	}
	if _, err := actionexec.UnboundSettingsDigest(dir); err != nil {
		return localstate.SignalPreparation{}, errHostState
	}
	return *p, nil
}

func samePrivatePath(path string, mode os.FileMode, bound os.FileInfo) bool {
	info, err := approval.CheckPrivate(path, mode)
	return err == nil && os.SameFile(info, bound)
}

func sameHostDir(supplied, bound string, info os.FileInfo) bool {
	dir, err := localstate.Dir(supplied, false)
	const mode = os.ModeDir | 0o700
	return err == nil && dir == bound && samePrivatePath(supplied, mode, info) && samePrivatePath(bound, mode, info)
}

func (h *hostBinding) pathsUnchanged() bool {
	return sameHostDir(filepath.Dir(h.inputPath), filepath.Dir(h.path), h.bindingDir) &&
		sameHostDir(h.inputState, h.proposal.StateDir, h.stateDir)
}

func (h *hostBinding) unchanged() bool {
	_, pins, err := readHostPins(h.path, h.inputPath)
	if err != nil || pins != h.pins {
		return false
	}
	paired, err := h.localPair()
	return err == nil && paired == h.paired && h.pathsUnchanged()
}

func (h *hostBinding) active(ctx context.Context) bool {
	return h.pathsUnchanged() && vault.CheckSignalPairActivation(ctx, h.proposal.StateDir, h.paired.Pair()) == nil && h.unchanged()
}

func (h *hostBinding) readAttention(ctx context.Context) (attention.Snapshot, error) {
	pair := h.paired.Pair()
	key, err := keychain.ReadPairedSignalAttention(ctx, h.proposal.StateDir, pair, h.scope.ReaderID)
	if err != nil {
		return attention.Snapshot{}, err
	}
	defer key.Clear()
	if !h.unchanged() {
		return attention.Snapshot{}, errHostState
	}
	work, err := h.reader.Read(ctx, key)
	if err != nil {
		return attention.Snapshot{}, err
	}
	// The paired slots can stay active even if the dedicated slot is removed, rotated or newly
	// aliased. Verify that the exact key used for this work is still the dedicated reader. Never
	// retry work or contact Signal with a replacement key in this call.
	if !h.pathsUnchanged() {
		return attention.Snapshot{}, errHostState
	}
	current, err := keychain.ReadPairedSignalAttention(ctx, h.proposal.StateDir, pair, h.scope.ReaderID)
	if err != nil {
		return attention.Snapshot{}, err
	}
	defer current.Clear()
	if !key.Same(current) {
		return attention.Snapshot{}, errHostReader
	}
	return work, nil
}
