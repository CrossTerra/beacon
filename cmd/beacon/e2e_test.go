package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/lease"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/outbox"
	"github.com/CrossTerra/beacon/internal/vault"
)

// TestE2E runs Beacon against a disposable Signal using the contract in docs/development.md.
func TestE2E(t *testing.T) {
	path := os.Getenv("BEACON_E2E_ENV")
	if path == "" {
		t.Skip("BEACON_E2E_ENV is unset; no Signal end-to-end test (see docs/development.md)")
	}
	env, err := readE2EContract(path)
	must(t, err)
	if env.collectorOnly {
		runE2ECollector(t, env)
		return
	}
	runE2EContract(t, env)
}

func runE2EContract(t *testing.T, env e2eContract) {
	t.Helper()
	const scope = approval.PlaybookOrg
	state, err := localstate.Dir(filepath.Join(t.TempDir(), "state"), true)
	must(t, err)
	var appKey keychain.Secret
	var checker *egresstest.SignalChecker
	if !t.Run("pairing", func(t *testing.T) {
		appKey, checker = pairE2E(t, env, state)
	}) || appKey.Empty() {
		return
	}
	defer appKey.Clear()
	wireContext := func(t *testing.T) context.Context { return checkedE2EContext(t, env.origin, checker) }
	allOnline := true
	run := func(name string, check func(*testing.T)) {
		ran := false
		t.Run(name, func(t *testing.T) { ran = true; check(t) })
		allOnline = allOnline && ran
	}

	run("question and answer", func(t *testing.T) {
		ctx := wireContext(t)
		list, err := approval.ReadOpenQuestions(ctx, env.origin, env.person, appKey.Authorize)
		must(t, err)
		i := slices.IndexFunc(list, func(q approval.OpenQuestion) bool { return q.ID == env.question })
		if i < 0 || !list[i].Answerable {
			t.Fatal("staged question is not in the answerable inbox")
		}
		q := list[i]
		answers := make([]approval.QuestionSelection, len(q.Prompts))
		wantAnswers := make([]any, 0, len(q.Prompts))
		for i, p := range q.Prompts {
			want := approval.Object{"header": p.Header, "selected": []any{}}
			if len(p.Options) > 0 {
				answers[i].Selected = []string{p.Options[0].Label}
				want["selected"] = []any{p.Options[0].Label}
			} else {
				answers[i].Custom = "Beacon end-to-end fixture answer."
				want["custom"] = answers[i].Custom
			}
			wantAnswers = append(wantAnswers, want)
		}
		answer, _, err := approval.FreezeQuestionAnswer(q, answers)
		must(t, err)
		assertE2EBinding(t, answer.Hash(), approval.Object{"question": env.question, "answers": wantAnswers})
		// Exercise the client wire claim, not the browser ceremony. This ID is
		// fixture data; Beacon's browser assertion path has its own tests.
		if result := approval.PostQuestionAnswer(ctx, env.origin, appKey.Authorize, answer, []byte("beacon-e2e-question"), time.Now()); result != approval.QuestionAnswered {
			t.Fatalf("question answer was not confirmed (result %d)", result)
		}
		list, err = approval.ReadOpenQuestions(ctx, env.origin, env.person, appKey.Authorize)
		must(t, err)
		if slices.ContainsFunc(list, func(q approval.OpenQuestion) bool { return q.ID == env.question }) {
			t.Fatal("answered question is still open")
		}
	})

	pb, err := approval.NewSignalPlaybook(env.origin, env.person, appKey.Authorize)
	must(t, err)
	defer pb.Close()
	run("playbook batch claim preparation", func(t *testing.T) {
		ctx := wireContext(t)
		ids := []string{env.draft, env.provenanceDraft}
		inbox, err := pb.Inbox(ctx)
		must(t, err)
		for _, id := range ids {
			if !slices.ContainsFunc(inbox.Asks, func(a approval.PlaybookAsk) bool { return a.Scope == scope && a.ID == id }) {
				t.Fatal("staged draft missing from the owner inbox")
			}
		}
		drafts, err := pb.Drafts(ctx, scope, ids, make(chan struct{}, 2))
		must(t, err)
		if len(drafts) != 2 || drafts[0].Provenance != nil || drafts[1].Provenance == nil || !drafts[1].OutsideDerived() {
			t.Fatal("did not read both the plain and the outside-derived provenance draft")
		}
		if _, err := approval.FreezePlaybookBatch(scope, drafts, nil); err == nil {
			t.Fatal("a draft with outside sources did not require acknowledgement")
		}
		batch, err := approval.FreezePlaybookBatch(scope, drafts, map[string]bool{env.draft: true, env.provenanceDraft: true})
		must(t, err)
		wantRefs := []approval.PlaybookRef{drafts[0].Ref(), drafts[1].Ref()}
		slices.SortFunc(wantRefs, func(a, b approval.PlaybookRef) int { return strings.Compare(a.ID, b.ID) })
		if batch.Scope() != scope || !batch.SourcesRead() || !slices.Equal(batch.Refs(), wantRefs) {
			t.Fatal("prepared batch did not bind the staged proposals and source acknowledgement")
		}
		wire := e2eBatchWire(t, wantRefs)
		if batch.Hash() != fmt.Sprintf("sha256:%x", sha256.Sum256(wire)) {
			t.Fatal("prepared batch hash does not match its wire references")
		}
	})

	run("playbook restore claim preparation", func(t *testing.T) {
		ctx := wireContext(t)
		restore, err := pb.RestoreReview(ctx, scope, env.restoreRelease, env.fyi, env.restoreEvent, time.Now(), true)
		must(t, err)
		must(t, pb.RecheckRestoreBase(ctx, restore))
		claim, err := restore.Freeze(true)
		must(t, err)
		if claim.Scope() != scope || claim.Kind() != "playbook.restored" || claim.SourcesRead() != restore.NeedsSources || len(restore.Changes) == 0 {
			t.Fatal("expected a prepared restore with reviewed changes")
		}
		assertE2EBinding(t, claim.Hash(), approval.Object{
			"subject": approval.PlaybookSubject(scope), "op": "restore", "target": env.restoreEvent, "base": env.fyi,
		})
	})

	run("playbook owner change claim preparation", func(t *testing.T) {
		owners, err := pb.OwnerReview(wireContext(t), scope, "add", env.ownerToAdd, env.ownerBase, time.Now(), true)
		must(t, err)
		claim := owners.Freeze()
		want := append(slices.Clone(owners.Owners), env.ownerToAdd)
		slices.Sort(want)
		if claim.Scope() != scope || claim.Kind() != "org.owners.set" || claim.SourcesRead() || !slices.Equal(want, owners.After) {
			t.Fatal("prepared owner change did not bind the new list")
		}
		ids := make([]any, 0, len(want))
		for _, id := range want {
			ids = append(ids, id)
		}
		assertE2EBinding(t, claim.Hash(), approval.Object{
			"subject": approval.PlaybookSubject(scope), "type": "org.owners.set", "base": env.ownerBase, "owners": ids,
		})
	})

	var release int64
	run("playbook FYI receipt", func(t *testing.T) {
		ctx := wireContext(t)
		inbox, err := pb.Inbox(ctx)
		must(t, err)
		i := slices.IndexFunc(inbox.FYIs, func(f approval.ReleaseFYI) bool { return f.ID == env.fyi && f.Scope == scope })
		if i < 0 {
			t.Fatal("staged release missing from the unread FYIs")
		}
		receipt, err := pb.OpenFYI(ctx, env.fyi)
		must(t, err)
		if receipt.ReleaseFYI != inbox.FYIs[i] || receipt.ReadAt.IsZero() {
			t.Fatal("FYI receipt did not match the unread release")
		}
		release = receipt.Release
		inbox, err = pb.Inbox(ctx)
		must(t, err)
		if slices.ContainsFunc(inbox.FYIs, func(f approval.ReleaseFYI) bool { return f.ID == env.fyi }) {
			t.Fatal("opened FYI is still unread")
		}
	})

	run("app-record delivery", func(t *testing.T) {
		deliverE2ERecords(t, wireContext(t), env, state, appKey)
	})
	run("collector", func(t *testing.T) {
		if !runE2ECollector(t, env) {
			allOnline = false
		}
	})

	// No shutdown marker on a failed online run. The harness owns cleanup.
	if t.Failed() {
		return
	}
	t.Run("start_session online then offline cache", func(t *testing.T) {
		if !allOnline {
			t.Fatal("run all online cases before the offline cache check")
		}
		ctx := wireContext(t)
		live := readE2ESessionPlaybook(t, ctx, state)
		if live["source"] != "signal" || live["stale"] != false || live["release"] != release || live["served_sha256"] == nil {
			t.Fatal("start_session did not serve the staged release live")
		}
		env.stopSignal(t)
		offline := readE2ESessionPlaybook(t, ctx, state) // New MCP connection; only the on-disk cache survives.
		live["source"], live["stale"] = "cache", true
		if !reflect.DeepEqual(offline, live) {
			t.Fatal("offline start_session did not serve the same release and content with stale cache provenance")
		}
	})
}

func checkedE2EContext(t *testing.T, origin string, checker *egresstest.SignalChecker) context.Context {
	return egress.WithRequestCheck(t.Context(), func(req *http.Request) error {
		if req.URL.Scheme+"://"+req.URL.Host != origin {
			err := errors.New("end-to-end request left the fixture origin")
			t.Error(err)
			return err
		}
		err := checker.Check(req)
		if err != nil {
			t.Error(err) // An unavailable-cache fallback must not mask an inventory failure.
		}
		return err
	})
}

func registerE2EBearer(checker *egresstest.SignalChecker, role string, key keychain.Secret) error {
	h := make(http.Header)
	key.Authorize(h)
	token, _ := strings.CutPrefix(h.Get("Authorization"), "Bearer ")
	return checker.Register(role, token)
}

// The real pairing exchange still validates and consumes its own reply. The
// fixture records digests of issued bearers before the CLI verifies each role.
func trackE2EPairingResponse(checker *egresstest.SignalChecker, response *http.Response) error {
	const limit = 32 << 10
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	response.Body.Close()
	var issued actionexec.SignalPairing
	defer issued.Clear()
	if err != nil || len(data) > limit || json.Unmarshal(data, &issued) != nil || issued.App == nil || issued.Collector == nil || issued.Assistant == nil {
		clear(data)
		return errors.New("end-to-end pairing fixture did not return three readable roles")
	}
	app, collector, assistant := issued.Credentials()
	for role, key := range map[string]keychain.Secret{"approval_app": app, "collector": collector, "assistant": assistant} {
		if err := registerE2EBearer(checker, role, key); err != nil {
			clear(data)
			return err
		}
	}
	response.Body = &e2ePairingBody{Reader: bytes.NewReader(data), data: data}
	return nil
}

type e2ePairingBody struct {
	*bytes.Reader
	data []byte
}

func (b *e2ePairingBody) Close() error { clear(b.data); return nil }

func pairE2E(t *testing.T, env e2eContract, state string) (keychain.Secret, *egresstest.SignalChecker) {
	t.Helper()
	checker, err := egresstest.NewSignalChecker()
	must(t, err)
	prompt := keychain.NewSignalPrompts(strings.NewReader(env.pairingCode+"\n"), io.Discard)
	origin, bearer, err := prompt.PairingCode(t.Context())
	must(t, err)
	defer bearer.Clear()
	if origin != env.origin {
		t.Fatal("end-to-end pairing code does not name the fixture origin")
	}
	must(t, registerE2EBearer(checker, "pairing_code", bearer))
	ctx := checkedE2EContext(t, env.origin, checker)
	// Exercise ExchangeSignalPairing and verification through the real CLI,
	// so start_session later uses the actual committed pairing.
	seedCLIFixtureVault(t, state)
	a, _, stderr := previewCLI()
	a.euid = func() int { return 501 }
	a.transport = func(allowed []string) http.RoundTripper {
		next := egress.Transport(allowed)
		return signalCheckTransport(func(req *http.Request) (*http.Response, error) {
			res, err := next.RoundTrip(req)
			if err == nil && req.Method == http.MethodPost && req.URL.Path == "/api/beacon/pair" && res.StatusCode == http.StatusOK {
				if err := trackE2EPairingResponse(checker, res); err != nil {
					t.Error(err)
					return nil, err
				}
			}
			return res, err
		})
	}
	if a.main(ctx, []string{"setup", "--state-dir", state, "--origin", "localhost", "--defer-registration"}) != 0 {
		t.Fatal("could not initialize temporary Beacon state")
	}
	stderr.Reset()
	a.stdin = strings.NewReader(env.pairingCode + "\nyes\n")
	if a.main(ctx, []string{"setup", "--pair", "--state-dir", state, "--signal-origin", env.origin, "--person", env.person}) != 0 {
		// The pairing CLI reports fixed errors, not credentials or upstream bodies.
		t.Fatal(stderr.String())
	}
	paired, err := localstate.LoadSignalPreparation(state)
	must(t, err)
	if paired == nil || paired.Version != 2 || paired.Person != env.person || "@"+paired.Handle != env.handle || paired.Origin != env.origin {
		t.Fatal("pairing did not commit the expected origin and person")
	}
	appKey, err := keychain.ReadPreparedSignal(state, paired.Pair(), vault.SignalRecordBinding(paired.Origin, paired.ApprovalActor))
	must(t, err)
	peer, err := approval.LoadSignalPeer(state, env.origin, env.person)
	must(t, err)
	if peer == nil || peer.Status != approval.SignalCapabilitiesKnown || !peer.Compatible() || len(peer.Missing) != 0 {
		t.Fatalf("paired fixture did not advertise all Beacon capabilities: %+v", peer)
	}
	caps, err := approval.ReadSignalCapabilities(ctx, env.origin, appKey.Authorize, nil)
	must(t, err)
	if caps.Status != approval.SignalCapabilitiesKnown || !caps.Compatible() || len(caps.Missing()) != 0 {
		t.Fatalf("bound approval app did not see all Beacon capabilities: %+v", caps.Missing())
	}
	return appKey, checker
}

// The reference fields are in canonical key order and their validated values
// use only ASCII identifier and digest characters. Encode the expected wire
// refs directly, independently of the production canonical statement builder.
func e2eBatchWire(t *testing.T, refs []approval.PlaybookRef) []byte {
	t.Helper()
	b, err := json.Marshal(refs)
	must(t, err)
	return b
}

// Compare the hash against the expected binding, not the frozen value's own inputs.
func assertE2EBinding(t *testing.T, got string, binding any) {
	t.Helper()
	b, err := approval.Canonical(binding)
	must(t, err)
	if got != fmt.Sprintf("sha256:%x", sha256.Sum256(b)) {
		t.Fatal("prepared claim does not bind the expected canonical bytes")
	}
}

func deliverE2ERecords(t *testing.T, ctx context.Context, env e2eContract, state string, appKey keychain.Secret) {
	t.Helper()
	now := time.Now()
	j, err := approval.OpenJournal(state, now, "")
	must(t, err)
	t.Cleanup(func() { must(t, j.Close()) })
	// Propose and decline locally. No action is approved, dispatched or sent to GitHub.
	p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "beacon-e2e", Reason: "Fixture record delivery",
		Params: approval.Object{"repo": "example/fixture", "number": int64(1), "base": "main", "head": strings.Repeat("a", 40), "method": "merge"},
	}, approval.PeerLabel{}, now)
	must(t, err)
	must(t, j.Decline(p.ID, "", now))
	wire, err := approval.NewSignalRecords(env.origin, appKey.Authorize)
	must(t, err)
	defer wire.Close()
	who := approval.SignalIdentity{Person: env.person, Handle: strings.TrimPrefix(env.handle, "@")}
	result, err := j.Drain(ctx, who, wire)
	must(t, err)
	if result != (approval.DrainResult{Sent: 2}) || j.DeliveryStatus() != (approval.DeliveryStatus{Delivered: 2}) {
		t.Fatalf("proposal and decline records were not acknowledged: %+v", result)
	}
}

func readE2ESessionPlaybook(t *testing.T, ctx context.Context, state string) approval.Object {
	t.Helper()
	c := startMCPTest(t, ctx, state)
	c.send(t, sessionCall)
	line := c.receive(t)
	c.finish(t)
	var reply struct {
		ID     int
		Result struct {
			Content []struct{ Type, Text string }
			IsError bool
		}
	}
	must(t, json.Unmarshal([]byte(line), &reply))
	if reply.ID != 2 || reply.Result.IsError || len(reply.Result.Content) != 1 || reply.Result.Content[0].Type != "text" {
		t.Fatal("expected one successful start_session result")
	}
	obj, err := approval.ParseObject([]byte(reply.Result.Content[0].Text))
	if err != nil {
		t.Fatal("invalid start_session result")
	}
	playbook, ok := obj["playbook"].(approval.Object)
	if !ok {
		t.Fatal("missing start_session playbook")
	}
	return playbook
}

func runE2ECollector(t *testing.T, env e2eContract) bool {
	t.Helper()
	base, key := env.origin, env.collectorKey
	u, err := url.Parse(base)
	must(t, err)
	probeTransport := egress.SingleRequestTransport([]string{egress.Address(u)})
	probeBearers := egresstest.Bearers{env.readerKey: "fixture_reader", key: "fixture_collector"}
	newReader := func(t *testing.T) *signalReader {
		client := &http.Client{Timeout: 10 * time.Second,
			Transport:     egresstest.SignalFixtureProbeTransport(t, probeBearers, probeTransport),
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		return &signalReader{t: t, base: base, key: env.readerKey, client: client}
	}
	sig := newReader(t)
	person := sig.me(env.readerKey)
	collector := sig.me(key)
	if "@"+person.Handle != env.handle || env.person != "" && person.ID != env.person ||
		!approval.ValidID(collector.ID, "act") || collector.Handle == person.Handle {
		t.Fatal("collector and reader keys did not identify the expected fixture roles")
	}
	store := keychain.NewMemory()
	store.Put("test", key)

	// The crash/retry cases share one fixture instance and its lease. A
	// collector-only rerun can reclaim that lease without reusing an outbox.
	state := newE2ECollectorState(t, env, collector.ID)
	identity := fixtureIdentity(env.handle)
	nonce := fmt.Sprintf("%d", time.Now().UnixNano())

	setup := func(t *testing.T, dir, n, stateDir string) (string, []expected) {
		t.Helper()
		cfg, want := writeSetupFor(t, dir, base, "send", n, env.handle)
		c, err := config.Load(cfg)
		must(t, err)
		c.State = stateDir
		data, err := c.Marshal()
		must(t, err)
		must(t, os.WriteFile(cfg, data, 0o600))
		return cfg, want
	}
	var stdout, stderr bytes.Buffer
	var rec *egresstest.Recorder
	beacon := func(args ...string) int {
		stdout.Reset()
		stderr.Reset()
		a := &app{stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr, now: time.Now,
			keychain: func() (keychain.Store, error) { return store, nil },
			transport: func(allowed []string) http.RoundTripper {
				return rec.Wrap(egress.Transport(allowed))
			}}
		return a.main(context.Background(), args)
	}
	h := &harness{t: t}

	dir := t.TempDir()
	cfg, want := setup(t, dir, nonce, state)
	allowed := h.egressList(cfg)
	rec = egresstest.New(t, allowed, nil)
	rec.TrackSignal(egress.Address(u), egresstest.Bearer("collector", key))
	pr1, issue3 := "fixture:pr:acme/app#1-"+nonce, "fixture:issue:3-"+nonce
	allRan := true
	run := func(name string, check func(*testing.T)) {
		ran := false
		t.Run(name, func(t *testing.T) { ran = true; check(t) })
		allRan = allRan && ran
	}

	run("dry run sends nothing", func(t *testing.T) {
		sig := newReader(t)
		if code := beacon("run", "--dry-run", "--once", "--config", cfg); code != 0 {
			t.Fatal(stderr.String())
		}
		if rec.Count() != 0 {
			t.Fatalf("dry run made %d requests", rec.Count())
		}
		for _, s := range []string{pr1, issue3} {
			if sig.thread(s) != nil {
				t.Fatalf("a thread covers %s after the dry run", s)
			}
		}
	})

	run("send writes the expected events and threads", func(t *testing.T) {
		sig := newReader(t)
		if code := beacon("run", "--once", "--config", cfg); code != 0 {
			t.Fatalf("%s\n%s", stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "Lease: held until") {
			t.Fatalf("lease not held:\n%s", stdout.String())
		}
		ob, err := outbox.Read(state)
		must(t, err)
		for _, w := range want[:4] {
			if e, _ := ob.Get(w.key); e.State != outbox.Sent || !strings.HasPrefix(e.EventID, "evt_") {
				t.Fatalf("%s: %+v", w.key, e)
			}
		}

		th := sig.thread(pr1)
		if th == nil {
			t.Fatalf("no thread for %s", pr1)
		}
		if th.Title != "Add retries" || len(th.Events) != 2 || len(th.Asks) != 1 {
			t.Fatalf("pr thread: %+v", th)
		}
		ask, own := th.Events[0], th.Events[1]
		if ask.Key != want[0].key || ask.Type != "fixture.review_requested" || ask.By != nil {
			t.Fatalf("ask event: %+v", ask)
		}
		if own.Key != want[1].key || own.By == nil || own.By.Identity != identity || own.By.Actor.Handle != person.Handle {
			t.Fatalf("own act: %+v", own)
		}
		a := th.Asks[0]
		if a.To.Handle != person.Handle || a.Asker.Handle != collector.Handle || a.Priority != "high" || a.ClosedBy != own.ID || a.Outcome != "handled" {
			t.Fatalf("pr ask (DEC-20, DEC-27): %+v", a)
		}

		it := sig.thread(issue3)
		if it == nil || len(it.Events) != 2 || len(it.Asks) != 1 {
			t.Fatalf("issue thread: %+v", it)
		}
		a = it.Asks[0]
		if a.DueAt != "2026-11-09T17:00:00.000Z" || a.ClosedBy != it.Events[1].ID || it.Events[1].By != nil {
			t.Fatalf("issue ask closed by another person's answer (close_by_others): %+v", a)
		}

		if !sig.eventByKey(want[0].key) {
			t.Fatal("search by key does not find a sent event; the checks below would prove nothing")
		}
		for _, w := range want[4:] {
			if sig.eventByKey(w.key) {
				t.Fatalf("%s item %s reached Signal", w.tier, w.key)
			}
		}
		for _, s := range []string{"fixture:pr:other/lib#4-" + nonce, "fixture:chat:5-" + nonce, "fixture:misc:6-" + nonce} {
			if sig.thread(s) != nil {
				t.Fatalf("held or dropped subject %s has a thread", s)
			}
		}
		for _, s := range rec.Seen() {
			found := false
			for _, a := range allowed {
				found = found || a == s
			}
			if !found {
				t.Fatalf("transport saw %s, egress lists %v", s, allowed)
			}
		}
	})

	run("a state snapshot is accepted and stored", func(t *testing.T) {
		sig := newReader(t)
		ob, err := outbox.Read(state)
		must(t, err)
		e, ok := ob.Get(want[0].key)
		if !ok || e.State != outbox.Sent || e.Status != 201 || !strings.HasPrefix(e.EventID, "evt_") {
			t.Fatalf("state snapshot was not accepted: %+v", e)
		}
		if !bytes.Contains(e.Body, []byte(`"fields":{"status":"open"}`)) || bytes.Contains(e.Body, []byte("UNLISTED-SECRET-HEAD")) {
			t.Fatalf("sent body: %s", e.Body)
		}
		ev := sig.event(e.EventID)
		fields, _ := ev.State["fields"].(map[string]any)
		if fields["status"] != "open" || ev.State["version"] != "1" || ev.State["status"] != nil {
			t.Fatalf("event state: %+v", ev.State)
		}
		snap := sig.snapshot(pr1)
		if snap.Fields["status"] != "open" || snap.Version != "1" || snap.EventID != e.EventID {
			t.Fatalf("stored snapshot: %+v", snap)
		}
		if _, listed := snap.Fields["head"]; listed {
			t.Fatalf("unlisted state field stored: %+v", snap.Fields)
		}
	})

	run("a crash between append and send produces one event", func(t *testing.T) {
		sig := newReader(t)
		n := nonce + "c"
		cfg, want := setup(t, dir, n, state)
		cmdEnv := []string{"BEACON_TEST_TOKEN=" + key}
		if code := runHelperEnv(t, "crash-after-append", cfg, cmdEnv); code != 86 {
			t.Fatalf("helper exit %d", code)
		}
		ob, err := outbox.Read(state)
		must(t, err)
		e, _ := ob.Get(want[0].key)
		if e.State != outbox.Pending {
			t.Fatalf("after crash: %+v", e)
		}
		if code := beacon("run", "--once", "--config", cfg); code != 0 {
			t.Fatal(stderr.String())
		}
		th := sig.thread("fixture:pr:acme/app#1-" + n)
		if th == nil {
			t.Fatal("missing thread after replaying the pending event")
		}
		count := 0
		for _, ev := range th.Events {
			if ev.Key == want[0].key {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("%d events with the crashed key", count)
		}
	})

	run("a crash after send is recorded as replayed", func(t *testing.T) {
		sig := newReader(t)
		n := nonce + "r"
		cfg, want := setup(t, dir, n, state)
		if code := runHelperEnv(t, "crash-after-send", cfg, []string{"BEACON_TEST_TOKEN=" + key}); code != 87 {
			t.Fatalf("helper exit %d", code)
		}
		if code := beacon("run", "--once", "--config", cfg); code != 0 {
			t.Fatal(stderr.String())
		}
		ob, err := outbox.Read(state)
		must(t, err)
		if e, _ := ob.Get(want[0].key); e.State != outbox.Replayed {
			t.Fatalf("state %s, want replayed", e.State)
		}
		if th := sig.thread("fixture:pr:acme/app#1-" + n); th == nil || len(th.Events) != 2 {
			t.Fatal("want two events on the thread after replay")
		}
	})

	run("a 409 stops the key", func(t *testing.T) {
		sig := newReader(t)
		n := nonce + "x"
		cfg, want := setup(t, dir, n, state)
		status := sig.post(key, fmt.Sprintf(`{"subject":"fixture:other-%s","type":"fixture.other","key":%q}`, n, want[0].key))
		if status != 201 {
			t.Fatalf("seed: %d", status)
		}
		if code := beacon("run", "--once", "--config", cfg); code != 0 {
			t.Fatal(stderr.String())
		}
		ob, err := outbox.Read(state)
		must(t, err)
		if e, _ := ob.Get(want[0].key); e.State != outbox.Rejected || e.Status != 409 || e.Code != "idempotency_conflict" {
			t.Fatalf("%+v", e)
		}
	})

	run("a second instance with the lease held sends nothing", func(t *testing.T) {
		sig := newReader(t)
		n := nonce + "b"
		cfg, want := setup(t, t.TempDir(), n, filepath.Join(t.TempDir(), "state"))
		if code := beacon("run", "--once", "--config", cfg); code != 0 {
			t.Fatal(stderr.String())
		}
		if !strings.Contains(stdout.String(), "Lease: held by another instance; nothing was sent.") {
			t.Fatalf("%s", stdout.String())
		}
		for _, w := range want {
			if sig.eventByKey(w.key) {
				t.Fatalf("second instance sent %s", w.key)
			}
		}
		if sig.thread("fixture:pr:acme/app#1-"+n) != nil {
			t.Fatal("second instance opened a thread")
		}
	})
	return allRan
}

func newE2ECollectorState(t *testing.T, env e2eContract, actor string) string {
	t.Helper()
	state := t.TempDir()
	// Only the fixture's lease holder ID survives conceptually across runs.
	// Don't persist credentials, cursors or outbox data outside t.TempDir.
	sum := sha256.Sum256([]byte("beacon-e2e-lease\x00" + env.origin + "\x00" + env.handle + "\x00" + actor))
	must(t, os.WriteFile(filepath.Join(state, lease.InstanceFile), []byte(fmt.Sprintf("%x\n", sum[:8])), 0o600))
	return state
}

func runHelperEnv(t *testing.T, mode, cfg string, env []string) int {
	t.Helper()
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		t.Setenv(k, v)
	}
	return runHelper(t, mode, cfg)
}

// signalReader reads Signal as the person, to check what Beacon wrote. It is the test's client, not Beacon's.
type signalReader struct {
	t      *testing.T
	base   string
	key    string
	client *http.Client
}

type actorRef struct {
	Handle string `json:"handle"`
}

type thread struct {
	Title  string `json:"title"`
	Events []struct {
		ID   string `json:"id"`
		Key  string `json:"key"`
		Type string `json:"type"`
		By   *struct {
			Identity string   `json:"identity"`
			Actor    actorRef `json:"actor"`
		} `json:"by"`
	} `json:"events"`
	Asks []struct {
		To       actorRef `json:"to"`
		Asker    actorRef `json:"asker"`
		Priority string   `json:"priority"`
		DueAt    string   `json:"due_at"`
		ClosedBy string   `json:"closed_by"`
		Outcome  string   `json:"outcome"`
	} `json:"asks"`
}

func (s *signalReader) get(path string, out any) int {
	return s.getAs(s.key, path, out)
}

func (s *signalReader) getAs(key, path string, out any) int {
	req, err := http.NewRequestWithContext(s.t.Context(), http.MethodGet, s.base+path, nil)
	must(s.t, err)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := s.client.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 && out != nil {
		must(s.t, json.NewDecoder(resp.Body).Decode(out))
	}
	return resp.StatusCode
}

func (s *signalReader) me(key string) struct{ ID, Handle string } {
	var reply struct{ Actor struct{ ID, Handle string } }
	if status := s.getAs(key, "/api/me", &reply); status != http.StatusOK || reply.Actor.Handle == "" {
		s.t.Fatalf("fixture identity read failed (HTTP %d)", status)
	}
	return reply.Actor
}

func (s *signalReader) thread(subject string) *thread {
	var th thread
	switch code := s.get("/api/threads?include=events,asks&subject="+url.QueryEscape(subject), &th); code {
	case 200:
		return &th
	case 404:
		return nil
	default:
		s.t.Fatalf("thread %s: %d", subject, code)
		return nil
	}
}

// eventByKey reports whether a threaded event holds key. Held and dropped items' subjects have no thread either,
// which the test checks separately.
func (s *signalReader) eventByKey(key string) bool {
	var page struct {
		Data []struct {
			Event struct {
				Key string `json:"key"`
			} `json:"event"`
		} `json:"data"`
	}
	if status := s.get("/api/search?group=event&limit=100&q="+url.QueryEscape("event-key:"+key), &page); status != http.StatusOK {
		s.t.Fatalf("fixture event search failed (HTTP %d)", status)
	}
	for _, d := range page.Data {
		if d.Event.Key == key {
			return true
		}
	}
	return false
}

type eventView struct {
	ID    string         `json:"id"`
	State map[string]any `json:"state"`
}

type snapshotView struct {
	EventID    string            `json:"event_id"`
	ObservedAt string            `json:"observed_at"`
	Version    string            `json:"version"`
	Fields     map[string]string `json:"fields"`
}

func (s *signalReader) event(id string) eventView {
	var ev eventView
	if code := s.get("/api/events/"+id, &ev); code != 200 {
		s.t.Fatalf("event %s: %d", id, code)
	}
	return ev
}

func (s *signalReader) snapshot(subject string) snapshotView {
	var page struct {
		State *snapshotView `json:"state"`
	}
	if code := s.get("/api/state?subject="+url.QueryEscape(subject), &page); code != 200 || page.State == nil {
		s.t.Fatalf("state %s: %d %+v", subject, code, page.State)
	}
	return *page.State
}

func (s *signalReader) post(key, body string) int {
	req, err := http.NewRequestWithContext(s.t.Context(), http.MethodPost, s.base+"/api/events", strings.NewReader(body))
	must(s.t, err)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}
