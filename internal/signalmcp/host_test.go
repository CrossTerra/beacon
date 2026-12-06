package signalmcp

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/vault"
)

func mustHost(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func committedHostFixture(t *testing.T) *hostBinding {
	return committedHostAt(t, "https://signal.fixture.test")
}

func committedHostAt(t *testing.T, origin string) *hostBinding {
	t.Helper()
	b, dir := fixture(t)
	review, err := approval.ParseOrigin(approval.LocalOrigin, "")
	mustHost(t, err)
	mustHost(t, localstate.Save(b.StateDir, review))
	j, err := approval.OpenJournal(b.StateDir, time.Now(), "")
	mustHost(t, err)
	journal := j.ID()
	mustHost(t, j.Close())
	mustHost(t, vault.Create(b.StateDir)) // File-backed fixture; never contact a key store or Signal.
	lock, err := approval.LockOffline(b.StateDir)
	mustHost(t, err)
	defer lock.Close()
	u, err := vault.BeginSignalPair(lock)
	mustHost(t, err)
	defer u.Close()
	base := u.Base()
	p := localstate.SignalPreparation{
		Version: 1, Origin: origin, Handle: "fixture", Journal: journal,
		Person: "act_01m6a6ft00e40r2081040g2082", ApprovalActor: "act_01m6a6ft00e40r2081040g2084", CollectorActor: "act_01m6a6ft00e40r2081040g2083",
		LocalBase: strings.Repeat("0", 64), VaultBase: hex.EncodeToString(base[:]),
	}
	app := []byte("sig_01m6a6ft00e40r2081040g2087_" + strings.Repeat("A", 43))
	collector := []byte("sig_01m6a6ft00e40r2081040g2088_" + strings.Repeat("B", 43))
	_, err = u.Commit(t.Context(), p.Pair(), app, collector, vault.SignalPairCommit{
		Prepare: func(bool) error { return localstate.PrepareSignal(lock, p, nil, nil) },
		Check:   func() error { return p.CheckInstance(b.StateDir) },
	})
	mustHost(t, err)
	pins, err := json.Marshal(approval.Object{
		"format": 1, "state_dir": b.StateDir, "session": b.Session, "checkout": b.Checkout, "model": b.Model,
		"read_scope": approval.Object{
			"origin": p.Origin, "person_id": p.Person, "handle": p.Handle, "collector_id": p.CollectorActor,
			"reader_id": "act_01m6a6ft00e40r2081040g2081",
			"threads": []approval.Object{{"id": "thr_01m6a6ft00e40r2081040g2085", "number": 42,
				"subject": "github:pr:fixture/work#9", "label": "Fixture review", "source": "code"}},
			"sources": approval.Object{"code": "no_channel_reach"},
		},
	})
	mustHost(t, err)
	path := filepath.Join(dir, "binding.json")
	mustHost(t, approval.WritePrivate(path, pins))
	h, err := loadHostBinding(path)
	mustHost(t, err)
	return h
}

func TestWhatNeedsMeMissingCapabilityStaysLocal(t *testing.T) {
	const reader = "sig_01m6a6ft00e40r2081040g2089_" + "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
	var calls atomic.Int32
	es := egresstest.NewSignalTLSServer(t, egresstest.Bearer("reader", reader), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.NotFound(w, r)
	}))
	defer es.Close()
	h := committedHostAt(t, es.URL)
	mustHost(t, vault.Put(h.proposal.StateDir, vault.SignalAttentionBinding(es.URL, h.paired.Person, h.scope.ReaderID), reader))
	build := approval.NewBeaconBuild("dev", "")
	caps := approval.SignalCapabilities{Status: approval.SignalCapabilitiesKnown, Signal: &approval.ServerBuild{Version: "1.0.0"}, Contracts: &approval.PeerContracts{Formats: []int{build.Format}}, Names: []string{}}
	caps.Contracts.Beacon.Commit = "0123456789abcde"
	mustHost(t, approval.SaveSignalPeer(h.proposal.StateDir, es.URL, h.paired.Person, approval.SignalPeerEntry{CheckedAt: time.Now(), Beacon: build, SignalCapabilities: caps}))
	s, err := lockSlot(h.proposal, hostSlotBase(h.path), h)
	mustHost(t, err)
	defer s.lock.Close()
	got, err := (&server{slot: s}).callTool(t.Context(), approval.Object{"name": whatNeeds})
	mustHost(t, err)
	if !reflect.DeepEqual(got, toolText(approval.MissingCapability("attention.read").Error(), true)) || calls.Load() != 0 {
		t.Fatalf("missing attention capability did not stay local: %+v", got)
	}
}

func TestHostRechecksActivationAfterDurableReceipt(t *testing.T) {
	h := committedHostFixture(t)
	base := hostSlotBase(h.path)
	s, err := lockSlot(h.proposal, base, h)
	mustHost(t, err)
	defer s.lock.Close()
	mustHost(t, s.save(receipt{})) // The pre-send marker is already durable when the socket replies.

	const id = "apr_01m7wyd4m0f858m2ga1850m2ga"
	link := approval.LocalOrigin + "/p/" + id
	reply := approval.Object{"id": id, "review_url": link, "status": "pending", "version": int64(1)}
	db := filepath.Join(h.proposal.StateDir, "unattended.kdbx")
	srv := &server{slot: s}
	result, err := srv.finishSubmission(t.Context(), reply, func(r receipt) error {
		if err := s.save(r); err != nil {
			return err
		}
		// Revoke only activation, after the real receipt write and directory flush have returned.
		return os.Rename(db, db+".held")
	})
	mustHost(t, err)
	denied := toolText("host_binding_unavailable", true)
	if !reflect.DeepEqual(result, denied) {
		t.Fatal("post-save activation loss released a handoff")
	}
	result, err = srv.callTool(t.Context(), approval.Object{"name": getReceipt})
	mustHost(t, err)
	if !reflect.DeepEqual(result, denied) {
		t.Fatal("read-back exposed the receipt while activation was unavailable")
	}

	mustHost(t, s.lock.Close())
	mustHost(t, os.Rename(db+".held", db))
	restarted, err := lockSlot(h.proposal, base, h)
	mustHost(t, err)
	defer restarted.lock.Close()
	if restarted.current == nil || restarted.current.id != id || restarted.current.reviewURL != link {
		t.Fatal("post-save refusal did not preserve the durable receipt")
	}
	result, err = (&server{slot: restarted}).callTool(t.Context(), approval.Object{
		"name": proposeRun, "arguments": approval.Object{"prompt": "fixture prompt", "reason": "fixture reason"},
	})
	mustHost(t, err)
	if !reflect.DeepEqual(result, toolText("submission_already_attempted; use get_run_receipt", true)) {
		t.Fatal("restoring activation admitted a second attempt")
	}
}

func TestHostRejectsBindingInStateDirectory(t *testing.T) {
	h := committedHostFixture(t)
	state := h.proposal.StateDir
	pins, err := os.ReadFile(h.path)
	mustHost(t, err)
	mustHost(t, approval.WritePrivate(filepath.Join(state, "binding.json"), pins))
	check := func(t *testing.T, dir string) {
		t.Helper()
		path := filepath.Join(dir, "binding.json")
		if _, err := HostEgress(path); !errors.Is(err, errHostPins) {
			t.Fatalf("egress did not refuse shared directory: %v", err)
		}
		if err := ServeHost(t.Context(), strings.NewReader(""), io.Discard, path); !errors.Is(err, errHostPins) {
			t.Fatalf("host did not refuse shared directory: %v", err)
		}
		if _, err := os.Lstat(hostSlotBase(path) + ".lock"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("refused host opened the slot in the state directory")
		}
	}
	t.Run("same_path", func(t *testing.T) { check(t, state) })
	t.Run("different_spelling", func(t *testing.T) {
		alias := filepath.Join(filepath.Dir(state), strings.ToUpper(filepath.Base(state)))
		original, err := os.Stat(state)
		mustHost(t, err)
		info, err := os.Stat(alias)
		if errors.Is(err, os.ErrNotExist) {
			t.Skip("fixture filesystem distinguishes these spellings")
		}
		mustHost(t, err)
		if alias == state || !os.SameFile(info, original) {
			t.Fatal("fixture did not create two spellings of the same directory")
		}
		check(t, alias)
	})
}

func TestHostRefusesRetargetedLaunchPaths(t *testing.T) {
	original := committedHostFixture(t)
	bindingDir, stateDir := filepath.Dir(original.path), original.proposal.StateDir
	root := t.TempDir()
	bindingAncestor, stateAncestor := filepath.Join(root, "binding-ancestor"), filepath.Join(root, "state-ancestor")
	mustHost(t, os.Symlink(filepath.Dir(bindingDir), bindingAncestor))
	mustHost(t, os.Symlink(filepath.Dir(stateDir), stateAncestor))
	inputPath := filepath.Join(bindingAncestor, filepath.Base(bindingDir), filepath.Base(original.path))
	raw, err := os.ReadFile(original.path)
	mustHost(t, err)
	pins, err := approval.ParseObject(raw)
	mustHost(t, err)
	pins["state_dir"] = filepath.Join(stateAncestor, filepath.Base(stateDir))
	b, err := json.Marshal(pins)
	mustHost(t, err)
	mustHost(t, approval.WritePrivate(original.path, b))

	h, err := loadHostBinding(inputPath)
	mustHost(t, err)
	s, err := lockSlot(h.proposal, hostSlotBase(h.path), h)
	mustHost(t, err)
	defer s.lock.Close()
	srv := &server{slot: s}
	if !srv.active(t.Context()) {
		t.Fatal("unchanged ancestor aliases did not resolve to the bound locations")
	}
	for _, tc := range []struct{ name, alias, bound string }{
		{"binding", bindingAncestor, bindingDir},
		{"state", stateAncestor, stateDir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := t.TempDir()
			leaf := filepath.Join(other, filepath.Base(tc.bound))
			mustHost(t, os.Mkdir(leaf, 0o700))
			if tc.alias == bindingAncestor {
				// The pins did not change, only the directory reached by the supplied path.
				mustHost(t, approval.WritePrivate(filepath.Join(leaf, filepath.Base(inputPath)), b))
			}
			mustHost(t, os.Rename(tc.alias, tc.alias+".held"))
			mustHost(t, os.Symlink(other, tc.alias))
			t.Cleanup(func() {
				mustHost(t, os.Remove(tc.alias))
				mustHost(t, os.Rename(tc.alias+".held", tc.alias))
			})
			result, err := srv.callTool(t.Context(), approval.Object{
				"name": proposeRun, "arguments": approval.Object{"prompt": "fixture prompt", "reason": "fixture reason"},
			})
			mustHost(t, err)
			if !reflect.DeepEqual(result, hostUnavailable()) || s.current != nil {
				t.Fatal("retargeting an ancestor admitted the tool on the old canonical path")
			}
			if _, err := os.Lstat(s.path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("a refusal before the tool call consumed the slot")
			}
		})
	}
}
