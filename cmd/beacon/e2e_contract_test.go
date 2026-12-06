package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

type e2eContract struct {
	collectorOnly                                        bool
	origin, collectorKey, readerKey                      string
	handle, person, pairingCode                          string
	question, draft, provenanceDraft                     string
	restoreRelease                                       int64
	restoreEvent, ownerBase, ownerToAdd, fyi, stopMarker string
}

func readE2EContract(path string) (e2eContract, error) {
	var e e2eContract
	f, err := approval.OpenPrivate(path, os.O_RDONLY)
	if err != nil {
		return e, errors.New("BEACON_E2E_ENV must name a private (0600) regular file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() > 64<<10 {
		return e, errors.New("cannot read BEACON_E2E_ENV within 64 KiB")
	}
	// Parse literals, never source the file or read individual keys from the process environment.
	const prefix = "BEACON_E2E_"
	s := bufio.NewScanner(f)
	values := make(map[string]string)
	for line := 1; s.Scan(); line++ {
		text := strings.TrimSpace(s.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		key, value, ok := strings.Cut(text, "=")
		key, prefixed := strings.CutPrefix(key, prefix)
		if !ok || !prefixed || value == "" || strings.TrimSpace(value) != value ||
			strings.IndexFunc(value, unicode.IsControl) >= 0 || values[key] != "" {
			return e, fmt.Errorf("invalid or duplicate BEACON_E2E_ENV entry on line %d", line)
		}
		values[key] = value
	}
	if s.Err() != nil {
		return e, errors.New("cannot read BEACON_E2E_ENV")
	}
	switch values["MODE"] {
	case "", "full":
	case "collector":
		e.collectorOnly = true
	default:
		return e, errors.New("BEACON_E2E_MODE must be full or collector")
	}
	delete(values, "MODE")
	type field struct {
		name string
		dest *string
	}
	fields := []field{
		{"SIGNAL_URL", &e.origin}, {"KEY", &e.collectorKey}, {"READER_KEY", &e.readerKey}, {"HANDLE", &e.handle},
	}
	var restoreRelease string
	if !e.collectorOnly {
		fields = append(fields, []field{
			{"PERSON_ID", &e.person}, {"PAIRING_CODE", &e.pairingCode}, {"QUESTION_ID", &e.question},
			{"DRAFT_ID", &e.draft}, {"PROVENANCE_DRAFT_ID", &e.provenanceDraft}, {"FYI_ID", &e.fyi},
			{"RESTORE_RELEASE", &restoreRelease}, {"RESTORE_EVENT_ID", &e.restoreEvent},
			{"OWNER_BASE_ID", &e.ownerBase}, {"NEW_OWNER_ID", &e.ownerToAdd}, {"STOP_MARKER", &e.stopMarker},
		}...)
	}
	for _, field := range fields {
		if values[field.name] == "" {
			return e, fmt.Errorf("%s%s is required in BEACON_E2E_ENV", prefix, field.name)
		}
		*field.dest = values[field.name]
		delete(values, field.name)
	}
	if len(values) != 0 {
		return e, errors.New("unexpected key in BEACON_E2E_ENV")
	}
	if _, err := approval.RecordEgress(e.origin); err != nil {
		return e, errors.New("BEACON_E2E_SIGNAL_URL must be a loopback HTTP or HTTPS origin")
	}
	u, _ := url.Parse(e.origin)
	if !net.ParseIP(u.Hostname()).IsLoopback() || u.Port() == "" {
		return e, errors.New("BEACON_E2E_SIGNAL_URL must use a literal loopback IP and an explicit port")
	}
	if !strings.HasPrefix(e.handle, "@") || !approval.ValidSignalHandle(e.handle[1:]) || e.readerKey == e.collectorKey ||
		strings.ContainsAny(e.collectorKey+e.readerKey, " \t") {
		return e, errors.New("BEACON_E2E_ENV must give an @handle and distinct collector and reader keys")
	}
	if e.collectorOnly {
		return e, nil
	}
	if !approval.ValidID(e.person, "act") || !approval.ValidID(e.ownerToAdd, "act") || e.person == e.ownerToAdd {
		return e, errors.New("BEACON_E2E_PERSON_ID and BEACON_E2E_NEW_OWNER_ID must be distinct actor IDs")
	}
	ids := []string{e.question, e.draft, e.provenanceDraft, e.restoreEvent, e.fyi, e.ownerBase}
	seen := make(map[string]bool)
	for _, id := range ids {
		if !approval.ValidID(id, "evt") || seen[id] {
			return e, errors.New("staged event IDs in BEACON_E2E_ENV must be valid and distinct")
		}
		seen[id] = true
	}
	e.restoreRelease, err = strconv.ParseInt(restoreRelease, 10, 64)
	if err != nil || e.restoreRelease < 1 || e.restoreRelease > 1<<53-1 {
		return e, errors.New("BEACON_E2E_RESTORE_RELEASE must be a positive release number")
	}
	if !filepath.IsAbs(e.stopMarker) || filepath.Clean(e.stopMarker) != e.stopMarker {
		return e, errors.New("BEACON_E2E_STOP_MARKER must be a clean absolute path")
	}
	if _, err := os.Lstat(e.stopMarker); !errors.Is(err, os.ErrNotExist) {
		return e, errors.New("BEACON_E2E_STOP_MARKER must not exist before the run")
	}
	return e, nil
}

func TestReadE2EContract(t *testing.T) {
	const basic = `# Disposable fixture
BEACON_E2E_SIGNAL_URL=http://127.0.0.1:18080
BEACON_E2E_KEY=collector-fixture
BEACON_E2E_READER_KEY=reader-fixture
BEACON_E2E_HANDLE=@fixture
`
	const collector = basic + "BEACON_E2E_MODE=collector\n"
	for _, tc := range []struct {
		name, body string
		wantError  string
	}{
		{"collector", collector, ""},
		{"incomplete full contract", basic, "BEACON_E2E_PERSON_ID is required"},
		{"duplicate key", collector + "BEACON_E2E_KEY=must-not-log\n", "line 7"},
		{"unknown key", collector + "BEACON_E2E_OTHER=must-not-log\n", "unexpected key"},
		{"shell syntax", "export " + collector, "line 1"},
		{"non-loopback origin", strings.Replace(collector, "http://127.0.0.1:18080", "https://example.test:443", 1), "literal loopback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "contract.env")
			must(t, os.WriteFile(path, []byte(tc.body), 0o600))
			e, err := readE2EContract(path)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) || strings.Contains(err.Error(), "must-not-log") {
					t.Fatal("expected a redacted contract error")
				}
				return
			}
			must(t, err)
			if !e.collectorOnly || e.handle != "@fixture" || e.collectorKey != "collector-fixture" || e.readerKey != "reader-fixture" {
				t.Fatal("collector contract was not loaded")
			}
		})
	}
	t.Run("full", func(t *testing.T) {
		dir := t.TempDir()
		path, marker := filepath.Join(dir, "contract.env"), filepath.Join(dir, "online done")
		body := basic + fmt.Sprintf(`BEACON_E2E_PERSON_ID=%s
BEACON_E2E_PAIRING_CODE=one-use-fixture
BEACON_E2E_QUESTION_ID=evt_01m0000000e008000000000001
BEACON_E2E_DRAFT_ID=evt_01m0000000e008000000000002
BEACON_E2E_PROVENANCE_DRAFT_ID=evt_01m0000000e008000000000003
BEACON_E2E_RESTORE_RELEASE=1
BEACON_E2E_RESTORE_EVENT_ID=evt_01m0000000e008000000000004
BEACON_E2E_FYI_ID=evt_01m0000000e008000000000005
BEACON_E2E_OWNER_BASE_ID=evt_01m0000000e008000000000006
BEACON_E2E_NEW_OWNER_ID=%s
BEACON_E2E_STOP_MARKER=%s
`, checkPerson, checkApp, marker)
		must(t, os.WriteFile(path, []byte(body), 0o600))
		e, err := readE2EContract(path)
		must(t, err)
		if e.collectorOnly || e.person != checkPerson || e.restoreRelease != 1 || e.stopMarker != marker {
			t.Fatal("full contract was not loaded")
		}
		must(t, os.WriteFile(marker, nil, 0o600))
		if _, err := readE2EContract(path); err == nil {
			t.Fatal("accepted a stale stop marker")
		}
	})
}

func TestFixturePairingWarmsSessionCache(t *testing.T) {
	f := signalPairingFixture(t, false, false)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" {
			sessionWriteReply(w, "beacon-start-get_playbook", sessionFixtureReply("get_playbook"), false)
			return
		}
		f.serveHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	f.origin = s.URL
	dir := t.TempDir()
	state, err := localstate.Dir(filepath.Join(dir, "state"), true)
	must(t, err)
	e := e2eContract{origin: s.URL, person: checkPerson, handle: "@fixture", pairingCode: f.code(s.URL), stopMarker: filepath.Join(dir, "stop")}
	key := pairE2E(t, e, state)
	defer key.Clear()
	live := readE2ESessionPlaybook(t, state)
	assertSessionProvenance(t, live, "signal", fixtureOrgManifest)
	// Only the fixture harness closes the server, and only after the marker.
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			if _, err := os.Stat(e.stopMarker); err == nil {
				s.Close()
				return
			}
			select {
			case <-t.Context().Done():
				return
			case <-tick.C:
			}
		}
	}()
	t.Cleanup(func() { <-done })
	e.stopSignal(t)
	live["source"], live["stale"] = "cache", true
	if got := readE2ESessionPlaybook(t, state); !reflect.DeepEqual(got, live) {
		t.Fatal("a fresh MCP connection did not read the warmed cache")
	}
}

func (e e2eContract) stopSignal(t *testing.T) {
	t.Helper()
	f, err := os.OpenFile(e.stopMarker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil || f.Close() != nil {
		t.Fatal("could not create BEACON_E2E_STOP_MARKER")
	}
	// The harness may verify writes before it stops Signal. An HTTP error
	// does not count as offline; wait for the local listener to go away.
	u, _ := url.Parse(e.origin)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	d := net.Dialer{Timeout: time.Second}
	for {
		conn, err := d.DialContext(ctx, "tcp", u.Host)
		if errors.Is(err, syscall.ECONNREFUSED) {
			return
		}
		if err == nil {
			conn.Close()
		}
		select {
		case <-ctx.Done():
			t.Fatal("the harness did not stop accepting connections at BEACON_E2E_SIGNAL_URL after the marker")
		case <-tick.C:
		}
	}
}
