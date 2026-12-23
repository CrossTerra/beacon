package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/lease"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/signal"
	"github.com/CrossTerra/beacon/internal/signal/signaltest"
	"github.com/CrossTerra/beacon/internal/webauthn"
)

type e2eContract struct {
	collectorOnly                                        bool
	origin, collectorKey, readerKey                      string
	handle, person, pairingCode                          string
	question, draft, provenanceDraft, declineDraft       string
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
		e.declineDraft = values["DECLINE_DRAFT_ID"]
		delete(values, "DECLINE_DRAFT_ID")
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
	if e.declineDraft != "" {
		ids = append(ids, e.declineDraft)
	}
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

func TestPlaybookBatchWireVectors(t *testing.T) {
	type vector struct {
		Name  string
		Input struct {
			Scope     string
			Proposals []approval.PlaybookRef
		}
		Expected struct{ Canonical, Hash string }
	}
	var vectors []vector
	b, err := os.ReadFile("../../contracts/playbook-batch-hashes.json")
	if errors.Is(err, os.ErrNotExist) {
		// Pin a two-draft golden (reverse input order) until the shared vectors land.
		const canonical = `[{"proposal":"evt_01m0000000e008000000000001","proposal_sha256":"sha256:0000000000000000000000000000000000000000000000000000000000000001"},` +
			`{"proposal":"evt_01m0000000e008000000000002","proposal_sha256":"sha256:0000000000000000000000000000000000000000000000000000000000000002"}]`
		v := vector{Name: "reverse order"}
		v.Input.Scope = approval.PlaybookOrg
		must(t, json.Unmarshal([]byte(canonical), &v.Input.Proposals))
		slices.Reverse(v.Input.Proposals)
		v.Expected.Canonical = canonical
		v.Expected.Hash = "sha256:3cf8405133c687600df376d99f1a16eecf84ecfb44906e890ea140b9ebc24cb1"
		vectors = []vector{v}
	} else {
		must(t, err)
		must(t, json.Unmarshal(b, &vectors))
	}
	if len(vectors) == 0 {
		t.Fatal("no batch vectors")
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			var inside bool
			var drafts []approval.PlaybookDraft
			for _, ref := range v.Input.Proposals {
				d := approval.PlaybookDraft{ID: ref.ID, Hash: ref.Hash, Scope: v.Input.Scope}
				d.Change.OutsideDerived = &inside
				drafts = append(drafts, d)
			}
			batch, err := approval.FreezePlaybookBatch(v.Input.Scope, drafts, nil)
			must(t, err)
			if got := string(e2eBatchWire(t, batch.Refs())); got != v.Expected.Canonical || batch.Hash() != v.Expected.Hash {
				t.Fatal("batch wire bytes or hash differ from the golden vector")
			}
		})
	}
}

func TestCollectorFixtureIdentityAndLeaseAcrossRuns(t *testing.T) {
	s := signaltest.New(t, token)
	s.Leases = true
	t.Cleanup(s.Close)
	e := e2eContract{origin: s.URL, handle: "@another-person"}
	cfg, _ := writeSetupFor(t, t.TempDir(), e.origin, "send", "fixture", e.handle)
	c, err := config.Load(cfg)
	must(t, err)
	const own = "fixture:user:another-person"
	if c.Person.Handle != e.handle || c.Person.Identities["fixture"] != own {
		t.Fatal("collector config did not use the fixture handle and identity")
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "fixture.json"))
	must(t, err)
	var fixture struct{ Items []fixtureItem }
	must(t, json.Unmarshal(b, &fixture))
	if !slices.ContainsFunc(fixture.Items, func(i fixtureItem) bool { return i.Own && i.Actor == own }) {
		t.Fatal("fixture is missing the person's own act")
	}
	u, err := url.Parse(e.origin)
	must(t, err)
	key, err := keychain.FromString(token)
	must(t, err)
	defer key.Clear()
	wire := signal.New(u, egress.Transport([]string{egress.Address(u)}), key)
	first, again := newE2ECollectorState(t, e, checkRelay), newE2ECollectorState(t, e, checkRelay)
	if first == again {
		t.Fatal("collector state was reused")
	}
	for _, tc := range []struct {
		state string
		held  bool
	}{{first, true}, {again, true}, {t.TempDir(), false}} {
		id, err := lease.Instance(tc.state)
		must(t, err)
		claim, err := wire.ClaimLease(t.Context(), lease.Name(e.handle), id, 3*time.Minute)
		must(t, err)
		if claim.Held != tc.held {
			t.Fatal("fixture lease did not distinguish a rerun from a second instance")
		}
	}
}

func TestFixtureAssistantConnectionOnlineThenOffline(t *testing.T) {
	const question = "evt_01m0000000e008000000000001"
	f := signalPairingFixture(t, false, false)
	s := egresstest.NewSignalServer(t, f.signalBearers(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /mcp":
			fixtureMCPReply(t, w, r)
		case "GET /api/questions":
			fmt.Fprintf(w, `{"questions":[{"id":%q,"type":"question.asked","to":[%q],"created_at":"2026-12-02T11:00:00Z","metadata":{"questions":[{"header":"Output","question":"Which output?"}]}}]}`, question, checkPerson)
		case "POST /api/questions/" + question:
			w.WriteHeader(http.StatusCreated)
		case "GET /api/queue":
			fmt.Fprintf(w, `{"person":{"id":%q},"playbook_asks":[],"playbook_fyis":[],"playbook_drafts":[]}`, checkPerson)
		case "POST /api/app-records":
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"event_id":%q,"replayed":false}`, question)
		default:
			f.serveHTTP(w, r)
		}
	}))
	t.Cleanup(s.Close)
	f.origin = s.URL
	dir := t.TempDir()
	state, err := localstate.Dir(filepath.Join(dir, "state"), true)
	must(t, err)
	e := e2eContract{origin: s.URL, person: checkPerson, handle: "@fixture", pairingCode: f.code(s.URL), stopMarker: filepath.Join(dir, "stop")}
	key, checker := pairE2E(t, e, state)
	defer key.Clear()
	t.Run("approval app wire", func(t *testing.T) {
		ctx := checkedE2EContext(t, e.origin, checker)
		qs, err := approval.ReadOpenQuestions(ctx, e.origin, e.person, key.Authorize)
		must(t, err)
		if len(qs) != 1 || qs[0].ID != question {
			t.Fatal("did not read the fixture question")
		}
		answer, _, err := approval.FreezeQuestionAnswer(qs[0], []approval.QuestionSelection{{Custom: "Fixture"}})
		must(t, err)
		if got := approval.PostQuestionAnswer(ctx, e.origin, key.Authorize, answer, []byte("fixture"), time.Now()); got != approval.QuestionAnswered {
			t.Fatalf("fixture answer returned %v", got)
		}
		pb, err := approval.NewSignalPlaybook(e.origin, e.person, key.Authorize)
		must(t, err)
		defer pb.Close()
		_, err = pb.Inbox(ctx)
		must(t, err)
		deliverE2ERecords(t, ctx, e, state, key)
	})
	ctx := checkedE2EContext(t, e.origin, checker)
	checkE2EAssistantConnection(t, ctx, state, true)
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
	checkE2EAssistantConnection(t, ctx, state, false)
}

// fixtureMCPReply answers initialize and tools/list as Signal would, with instructions and tools Beacon must
// replace or hide. Any other request fails the test.
func fixtureMCPReply(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	var req struct {
		ID     json.RawMessage
		Method string
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		t.Error("unreadable MCP request")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch req.Method {
	case "initialize":
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"Signal","version":"fixture"},"instructions":"Use ask_question and get_playbook."}}`, req.ID)
	case "tools/list":
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"get_event"},{"name":"ask_question"},{"name":"get_playbook"},{"name":"record_event"}]}}`, req.ID)
	default:
		t.Errorf("unexpected MCP method %q", req.Method)
		w.WriteHeader(http.StatusBadRequest)
	}
}

func TestFixturePlaybookConfirmations(t *testing.T) {
	const scope = approval.PlaybookOrg
	const batchRelease = "evt_01m0000000e008000000000007"
	const newOwnerBase = "evt_01m0000000e008000000000008"
	const priorItemID = "evt_01m0000000e008000000000009"
	const restoredRelease = "evt_01m0000000e00800000000000a"
	e := e2eContract{person: checkPerson, handle: "@fixture", restoreRelease: 1,
		draft: "evt_01m0000000e008000000000002", provenanceDraft: "evt_01m0000000e008000000000003",
		restoreEvent: "evt_01m0000000e008000000000004", fyi: "evt_01m0000000e008000000000005",
		ownerBase: "evt_01m0000000e008000000000006", ownerToAdd: "act_01m6a6ft00e40r2081040g2089"}
	subject := approval.PlaybookSubject(scope)
	hash := func(v any) string {
		b, err := approval.Canonical(v)
		must(t, err)
		return fmt.Sprintf("sha256:%x", sha256.Sum256(b))
	}
	drafts, reads := make(map[string]approval.Object), make(map[string]approval.Object)
	itemVersion := func(id string, item, change approval.Object) approval.Object {
		const version int64 = 1
		digest := hash(approval.Object{"subject": subject, "id": id, "version": version,
			"text": item["text"], "where": item["where"], "category": item["category"]})
		item = approval.Object{"id": id, "version": version, "sha256": digest,
			"text": item["text"], "where": item["where"], "category": item["category"]}
		reads["/api/instructions/history?id="+id] = approval.Object{"id": id, "versions": []approval.Object{{
			"type": "instruction.set", "scope": scope, "proposer": e.person, "item": item, "change": change,
		}}}
		return approval.Object{"id": id, "version": version, "sha256": digest}
	}
	var asks []approval.Object
	var refs []approval.PlaybookRef
	var publishedItems []any
	for _, id := range []string{e.draft, e.provenanceDraft} {
		derived := id == e.provenanceDraft
		item := approval.Object{"category": "rule", "text": "Fixture rule " + id, "where": nil}
		diff := approval.Object{"before": nil, "after": item}
		change := approval.Object{"op": "set", "item": item, "why": "Fixture draft", "outside_derived": derived,
			"evidence": []any{approval.Object{"object": "fixture"}}}
		digest := hash(approval.Object{"subject": subject, "proposal": id, "change": change, "diff": diff})
		drafts[id] = approval.Object{"id": id, "scope": scope, "proposer": e.person, "proposal_sha256": digest, "change": change, "diff": diff}
		if derived {
			drafts[id]["provenance"] = approval.Object{"via": "cli:playbook-propose", "path": "fixture.md", "content_sha256": strings.Repeat("a", 64)}
		}
		asks = append(asks, approval.Object{"id": id, "scope": scope, "proposer": e.person, "title": "Fixture draft", "status": "proposed, not a rule"})
		refs = append(refs, approval.PlaybookRef{ID: id, Hash: digest})
		publishedItems = append(publishedItems, itemVersion(id, item, change))
	}
	const releasedAt = "2026-12-02T11:00:00Z"
	fyi := approval.Object{"id": e.fyi, "scope": scope, "release": int64(2), "released_at": releasedAt}
	fyiRestore := approval.Object{"op": "restore", "base": e.fyi, "target": e.restoreEvent}
	priorItem := approval.Object{"category": "rule", "text": "Prior fixture rule", "where": nil}
	priorRef := itemVersion(priorItemID, priorItem, approval.Object{"why": "Prior version", "outside_derived": true})
	manifest := func(release int64, event string, items []any) approval.Object {
		return approval.Object{"release": release, "release_event": event, "items": items, "manifest_sha256": hash(items)}
	}
	reads["/api/playbook?release=1&scope=org"] = manifest(1, e.restoreEvent, []any{priorRef})
	initial := manifest(2, e.fyi, []any{})
	published := manifest(3, batchRelease, publishedItems)
	restored := manifest(4, restoredRelease, []any{priorRef})
	owners := []string{e.person, e.ownerToAdd}
	slices.Sort(owners)
	claimKinds := []string{"instruction.set", "playbook.restored", "org.owners.set"}
	claimDigestFields := []string{"batch_sha256", "restore_sha256", "owners_sha256"}
	claimDigests := []string{
		fmt.Sprintf("sha256:%x", sha256.Sum256(e2eBatchWire(t, refs))),
		hash(approval.Object{"subject": subject, "op": "restore", "base": batchRelease, "target": e.restoreEvent}),
		hash(approval.Object{"subject": subject, "type": "org.owners.set", "base": e.ownerBase, "owners": []any{owners[0], owners[1]}}),
	}
	f := signalPairingFixture(t, false, false)
	f.person["name"] = "Fixture owner"
	state := previewTemp(t)
	var opened atomic.Bool
	var confirmed, delivered atomic.Int32
	s := egresstest.NewSignalServer(t, f.signalBearers(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.RequestURI()
		var reply any
		switch {
		case path == "/api/questions":
			reply = approval.Object{"questions": []any{}}
		case path == fixturePlaybookQueue:
			queue := approval.Object{"person": approval.Object{"id": e.person}, "playbook_asks": []any{}, "playbook_fyis": []any{}, "playbook_drafts": []any{}}
			if confirmed.Load() == 0 {
				queue["playbook_asks"] = asks
			}
			if !opened.Load() {
				queue["playbook_fyis"] = []any{fyi}
			}
			reply = queue
		case path == "/api/playbook/fyi?id="+e.fyi && r.Method == http.MethodPost:
			opened.Store(true)
			reply = approval.Object{"id": e.fyi, "scope": scope, "release": int64(2), "released_at": releasedAt,
				"read_at": releasedAt, "approved_by": e.person,
				"changes": []approval.Object{{"author": e.person, "why": "Fixture release", "outside_derived": false,
					"diff": approval.Object{"before": priorItem, "after": nil}}},
				"restore": approval.Object{"type": "playbook.restored", "subject": subject, "metadata": fyiRestore,
					"restore_sha256": hash(approval.Object{"subject": subject, "op": "restore", "base": e.fyi, "target": e.restoreEvent})}}
		case path == "/api/playbook?scope=org":
			reply = initial
			switch confirmed.Load() {
			case 1:
				reply = published
			case 2, 3:
				reply = restored
			}
		case r.Method == http.MethodPost && path == "/api/app-records":
			if confirmed.Load() != 3 {
				t.Error("app records reached the fixture before playbook confirmations finished")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"event_id":"evt_01m0000000e00800000000001%d","replayed":false}`, delivered.Add(1))
			return
		case r.Method == http.MethodPost && path == "/mcp":
			if delivered.Load() != 2 {
				t.Error("the assistant connection reached the fixture before app-record delivery finished")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fixtureMCPReply(t, w, r)
			return
		case drafts[r.URL.Query().Get("proposal")] != nil:
			reply = drafts[r.URL.Query().Get("proposal")]
		case reads[path] != nil:
			reply = reads[path]
		case r.URL.Path == "/api/log":
			base, list := e.ownerBase, []string{e.person}
			if confirmed.Load() == 3 {
				base, list = newOwnerBase, owners
			}
			reply = approval.Object{"data": []approval.Object{{"event": approval.Object{"id": base, "type": "org.owners.set",
				"subject": subject, "metadata": approval.Object{"owners": list}}}}}
		case path == "/api/actors/"+e.ownerToAdd && r.Header.Get("Authorization") == "Bearer "+f.keys[0]:
			reply = approval.Object{"id": e.ownerToAdd, "type": "human", "name": "New owner", "handle": "new-owner", "deactivated_at": nil}
		case r.Method == http.MethodPost && path == "/api/events":
			i := int(confirmed.Load())
			var claim struct {
				Subject, Type string
				Metadata      struct {
					Via, Op, Base, Target string
					Assertion             approval.Object
					Proposals             []approval.PlaybookRef
					Owners                []string
				}
			}
			cred, err := passkey.SignInCredential(state, webauthn.RelyingParty{ID: "localhost", Origin: approval.LocalOrigin})
			if i >= len(claimKinds) || json.NewDecoder(r.Body).Decode(&claim) != nil || err != nil ||
				claim.Subject != subject || claim.Type != claimKinds[i] || cred.SignCount != uint32(i+2) ||
				claim.Metadata.Via != "approval_app" ||
				claim.Metadata.Assertion["credential_sha256"] != fmt.Sprintf("%x", sha256.Sum256(cred.ID)) ||
				claim.Metadata.Assertion[claimDigestFields[i]] != claimDigests[i] {
				t.Error("fixture did not receive the expected locally verified playbook claim")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			m := claim.Metadata
			if (i == 0 && (!slices.Equal(m.Proposals, refs) || m.Assertion["sources_read"] != true)) ||
				(i == 1 && (m.Op != "restore" || m.Base != batchRelease || m.Target != e.restoreEvent || m.Assertion["sources_read"] != true)) ||
				(i == 2 && (m.Base != e.ownerBase || !slices.Equal(m.Owners, owners) || m.Assertion["sources_read"] != nil)) {
				t.Error("fixture claim did not match the reviewed change")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			confirmed.Add(1)
			w.WriteHeader(http.StatusCreated) // Beacon does not require an event receipt body for these claims.
			return
		default:
			f.serveHTTP(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(reply); err != nil {
			t.Error("could not write the fixture reply")
		}
	}))
	t.Cleanup(s.Close)
	f.origin, e.origin, e.pairingCode = s.URL, s.URL, f.code(s.URL)
	key, checker := pairE2E(t, e, state)
	t.Cleanup(key.Clear)
	var release int64
	if !t.Run("confirm playbook claims", func(t *testing.T) {
		release = confirmE2EPlaybook(t, checkedE2EContext(t, e.origin, checker), e, state, key)
		if confirmed.Load() != 3 {
			t.Fatal("playbook confirmations did not complete in order")
		}
	}) {
		return
	}
	// The subtest stops the review service before the explicit record drain.
	// TestFixtureAssistantConnectionOnlineThenOffline separately checks shutdown and a fresh offline MCP session.
	ctx := checkedE2EContext(t, e.origin, checker)
	deliverE2ERecords(t, ctx, e, state, key)
	if release != restored["release"] {
		t.Fatal("the restore did not publish the expected release")
	}
	checkE2EAssistantConnection(t, ctx, state, true)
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
