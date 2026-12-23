package signal_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/signal"
	"github.com/CrossTerra/beacon/internal/signal/signaltest"
	"github.com/CrossTerra/beacon/internal/signalpeer"
)

const token = "sig_test_token"

func client(t *testing.T, s *signaltest.Server, features ...string) (*signal.Client, *[]time.Duration) {
	t.Helper()
	store := keychain.NewMemory()
	store.Put("acct", token)
	secret, _ := store.Get("acct")
	u, _ := url.Parse(s.URL)
	var rt http.RoundTripper = http.DefaultTransport
	if len(features) != 0 {
		rt = egresstest.SignalTransport(t, signaltest.CollectorBearers(token), rt, features...)
	}
	c := signal.New(u, egress.Guard([]string{egress.Address(u)}, rt), secret)
	var slept []time.Duration
	c.Sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
	return c, &slept
}

var body = []byte(`{"subject":"s","type":"t","key":"k1","open":{}}`)

func TestCollectorCapabilitiesAreOnlyAnAvailabilityGate(t *testing.T) {
	const wire = `{"subject":"gmail:fixture","type":"gmail.message","key":"fixture:1","sealed":{"level":"owner"}}`
	full := egresstest.CapabilitiesReply(t)
	none := full[:strings.LastIndex(full, `[`)] + `[]}`
	var outbound atomic.Int32
	var advertiseAll atomic.Bool
	fake := egresstest.NewSignalServer(t, signaltest.CollectorBearers(token), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == signalpeer.SignalCapabilitiesPath {
			reply := none
			if advertiseAll.Load() {
				reply = full
			}
			fmt.Fprint(w, reply)
			return
		}
		outbound.Add(1)
		switch r.URL.Path {
		case "/api/events":
			b, err := io.ReadAll(r.Body)
			if err != nil || string(b) != wire {
				t.Errorf("capability changed projected bytes: %s (%v)", b, err)
			}
			w.WriteHeader(201)
			fmt.Fprint(w, `{"event":{"id":"evt_01m0000000e008000000000001"}}`)
		case "/api/me":
			fmt.Fprint(w, `{"actor":{"id":"act_01m6a6ft00e40r2081040g2081","handle":"fixture"},"scopes":["read","write","relay"]}`)
		case "/api/restrictions":
			fmt.Fprint(w, `{"data":[{"prefix":"gmail:fixture:"}]}`)
		case "/api/leases":
			fmt.Fprint(w, `{"held":true,"expires_at":"2026-12-06T12:00:00Z"}`)
		default:
			t.Error("unexpected collector route")
		}
	}), "capability_discovery", "collect_events", "personal_events", "collector_leases", "key_set", "restriction_review")
	defer fake.Close()
	secret, err := keychain.FromString(token)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Clear()
	u, _ := url.Parse(fake.URL)
	c := signal.New(u, egress.Transport([]string{egress.Address(u)}), secret)
	var caps signalpeer.SignalCapabilities
	c.CapabilityPolicy.Gate = func() signalpeer.SignalCapabilities { return caps }
	ctx := t.Context()
	read := func() {
		t.Helper()
		caps, err = signalpeer.ReadSignalCapabilities(ctx, fake.URL, buildinfo.Collector, secret.Authorize, nil)
		if err != nil || caps.Unknown() {
			t.Fatalf("discovery: %v", err)
		}
	}
	check := func(err error, missing string) {
		t.Helper()
		if missing == "" && err == nil {
			return
		}
		if missing == "" || !errors.Is(err, signalpeer.MissingCapability(missing)) {
			t.Fatalf("got %v, want missing %q", err, missing)
		}
	}
	read()
	_, err = c.Write(ctx, []byte(wire))
	check(err, "collector.sealed_events")
	_, err = c.Write(ctx, body)
	check(err, "collector.events")
	_, err = c.ClaimLease(ctx, "beacon:fixture", "fixture:lease", time.Minute)
	check(err, "collector.leases")
	_, err = c.Restrictions(ctx)
	check(err, "collector.restrictions")
	_, err = c.Me(ctx)
	check(err, "collector.key_check")
	if outbound.Load() != 0 {
		t.Fatal("a feature call escaped with an empty list")
	}
	advertiseAll.Store(true)
	read()
	_, err = c.Write(ctx, []byte(wire))
	check(err, "")
	_, err = c.ClaimLease(ctx, "beacon:fixture", "fixture:lease", time.Minute)
	check(err, "")
	_, err = c.Restrictions(ctx)
	check(err, "")
	_, err = c.Me(ctx)
	check(err, "")
	if outbound.Load() != 4 {
		t.Fatalf("claims-all request count: %d", outbound.Load())
	}
}

func TestCollectorSealingCapabilityOnlyGatesSealedBodies(t *testing.T) {
	plain := []byte(`{"subject":"gmail:fixture","type":"gmail.message","key":"fixture:1","state":{}}`)
	sealed := []byte(`{"subject":"gmail:fixture","type":"gmail.message","key":"fixture:2","sealed":{"level":"owner"}}`)
	s := signaltest.New(t, token)
	defer s.Close()
	c, _ := client(t, s, "personal_events", "sealed_events")
	caps := signalpeer.SignalCapabilities{
		Status: signalpeer.SignalCapabilitiesKnown, Contracts: &signalpeer.PeerContracts{Formats: []int{signalpeer.NewBeaconBuild("dev", "").Format}},
		Names: []string{"collector.events", "collector.restrictions"},
	}
	c.CapabilityPolicy.Gate = func() signalpeer.SignalCapabilities { return caps }
	if got, err := c.Write(t.Context(), plain); err != nil || got.Outcome != signal.Written || len(s.Events()) != 1 || !bytes.Equal(s.Events()[0].Body, plain) {
		t.Fatalf("the optional seal capability blocked or altered a plain event: %+v %v", got, err)
	}
	if _, err := c.Write(t.Context(), sealed); !errors.Is(err, signalpeer.MissingCapability("collector.sealed_events")) || len(s.Events()) != 1 || len(s.RequestsFor("fixture:2")) != 0 {
		t.Fatalf("a sealed event escaped without sealing support: %v", err)
	}
	caps.Names = slices.Delete(caps.Names, 1, 2)
	if _, err := c.Write(t.Context(), plain); !errors.Is(err, signalpeer.MissingCapability("collector.restrictions")) || len(s.RequestsFor("fixture:1")) != 1 {
		t.Fatalf("a personal event escaped without restriction support: %v", err)
	}
}

func TestMe(t *testing.T) {
	s := signaltest.New(t, token)
	defer s.Close()
	c, _ := client(t, s, "key_set")
	me, err := c.Me(context.Background())
	if err != nil || me.Handle != "beacon" || strings.Join(me.Scopes, ",") != "read,write,relay" {
		t.Fatalf("%+v %v", me, err)
	}
	s.Token = "other"
	if _, err := c.Me(context.Background()); !errors.Is(err, signal.ErrUnauthorized) {
		t.Fatalf("refused key: %v", err)
	}
}

func TestWrittenReplayedConflict(t *testing.T) {
	s := signaltest.New(t, token)
	defer s.Close()
	c, _ := client(t, s, "collect_events")
	res, err := c.Write(context.Background(), body)
	if err != nil || res.Outcome != signal.Written || res.Status != 201 || res.EventID == "" {
		t.Fatalf("first: %+v %v", res, err)
	}
	again, err := c.Write(context.Background(), body)
	if err != nil || again.Outcome != signal.Replayed || again.Status != 200 || again.EventID != res.EventID {
		t.Fatalf("replay: %+v %v", again, err)
	}
	other, err := c.Write(context.Background(), []byte(`{"subject":"s","type":"t","key":"k1","open":{"title":"x"}}`))
	if err != nil || other.Outcome != signal.Conflict || other.Status != 409 || other.Code != "idempotency_conflict" {
		t.Fatalf("conflict: %+v %v", other, err)
	}
	if n := len(s.RequestsFor("k1")); n != 3 {
		t.Fatalf("a final answer was retried: %d requests", n)
	}
}

func TestRateLimitRespected(t *testing.T) {
	s := signaltest.New(t, token)
	defer s.Close()
	s.Script = func(n int, _ signaltest.Request) signaltest.Reply {
		if n == 1 {
			return signaltest.Reply{Status: 429, Body: `{"error":{"code":"rate_limited","message":"Too many requests."}}`,
				Headers: map[string]string{"Retry-After": "7"}}
		}
		return signaltest.Reply{}
	}
	c, slept := client(t, s)
	res, err := c.Write(context.Background(), body)
	if err != nil || res.Outcome != signal.Written {
		t.Fatalf("%+v %v", res, err)
	}
	if len(*slept) != 1 || (*slept)[0] != 7*time.Second {
		t.Fatalf("slept %v, want [7s]", *slept)
	}
}

func TestServerErrorsBackOffAndResendSameBytes(t *testing.T) {
	s := signaltest.New(t, token)
	defer s.Close()
	s.Script = func(n int, _ signaltest.Request) signaltest.Reply {
		if n <= 3 {
			return signaltest.Reply{Status: 503, Body: `{"error":{"code":"unavailable","message":"x"}}`}
		}
		return signaltest.Reply{}
	}
	c, slept := client(t, s)
	res, err := c.Write(context.Background(), body)
	if err != nil || res.Outcome != signal.Written {
		t.Fatalf("%+v %v", res, err)
	}
	if want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}; len(*slept) != 3 || (*slept)[2] != want[2] {
		t.Fatalf("backoff %v, want %v", *slept, want)
	}
	for _, r := range s.Requests() {
		if !bytes.Equal(r.Body, body) {
			t.Fatalf("attempt sent %s, want %s", r.Body, body)
		}
	}
}

func TestUnavailableAfterAttempts(t *testing.T) {
	s := signaltest.New(t, token)
	defer s.Close()
	s.Script = func(int, signaltest.Request) signaltest.Reply {
		return signaltest.Reply{Status: 502, Body: `bad gateway`}
	}
	c, _ := client(t, s)
	_, err := c.Write(context.Background(), body)
	if !errors.Is(err, signal.ErrUnavailable) {
		t.Fatalf("err %v", err)
	}
	if len(s.Requests()) != c.Attempts {
		t.Fatalf("%d requests, want %d", len(s.Requests()), c.Attempts)
	}
}

func TestRefusedAndUnauthorized(t *testing.T) {
	s := signaltest.New(t, token)
	defer s.Close()
	s.Script = func(int, signaltest.Request) signaltest.Reply {
		return signaltest.Reply{Status: 422, Body: `{"error":{"code":"ask_not_found","message":"No event with asks matches that entry in closes."}}`}
	}
	c, _ := client(t, s)
	res, err := c.Write(context.Background(), body)
	if err != nil || res.Outcome != signal.Refused || res.Code != "ask_not_found" || len(s.Requests()) != 1 {
		t.Fatalf("%+v %v", res, err)
	}

	bad := signaltest.New(t, "another token", token)
	defer bad.Close()
	c, _ = client(t, bad)
	if _, err := c.Write(context.Background(), body); !errors.Is(err, signal.ErrUnauthorized) || len(bad.Requests()) != 1 {
		t.Fatalf("unauthorized: %v, %d requests", err, len(bad.Requests()))
	}
}

func TestBearerHeader(t *testing.T) {
	s := signaltest.New(t, token)
	defer s.Close()
	c, _ := client(t, s)
	if res, err := c.Write(context.Background(), body); err != nil || res.Outcome != signal.Written {
		t.Fatalf("the fake accepts only the right bearer: %+v %v", res, err)
	}
}

func TestEgressGuardIsFinal(t *testing.T) {
	store := keychain.NewMemory()
	store.Put("a", token)
	secret, _ := store.Get("a")
	u, _ := url.Parse("https://signal.example.test")
	c := signal.New(u, egress.Guard([]string{"elsewhere.test:443"}, http.DefaultTransport), secret)
	c.Sleep = func(context.Context, time.Duration) error { t.Fatal("retried a denied host"); return nil }
	_, err := c.Write(context.Background(), body)
	var denied *egress.DeniedError
	if !errors.As(err, &denied) || denied.Address != "signal.example.test:443" {
		t.Fatalf("err %v", err)
	}
}

// The client, on the production transport, treats a redirect as a final answer and never follows it.
func TestRedirectNotFollowed(t *testing.T) {
	var followed atomic.Int32
	srv := egresstest.NewSignalServer(t, egresstest.Bearer("collector", token), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/events" {
			followed.Add(1)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusPermanentRedirect)
	}))
	defer srv.Close()
	store := keychain.NewMemory()
	store.Put("a", token)
	secret, _ := store.Get("a")
	u, _ := url.Parse(srv.URL)
	c := signal.New(u, egress.Transport([]string{egress.Address(u)}), secret)
	res, err := c.Write(context.Background(), body)
	if err != nil || res.Outcome != signal.Refused || res.Status != http.StatusPermanentRedirect || followed.Load() != 0 {
		t.Fatalf("%+v %v, followed %d", res, err, followed.Load())
	}
}

// A context deadline ends a write, including a wait Signal asked for.
func TestDeadlineEndsRetryAfter(t *testing.T) {
	s := signaltest.New(t, token)
	defer s.Close()
	s.Script = func(int, signaltest.Request) signaltest.Reply {
		return signaltest.Reply{Status: 429, Body: `{}`, Headers: map[string]string{"Retry-After": "60"}}
	}
	store := keychain.NewMemory()
	store.Put("acct", token)
	secret, _ := store.Get("acct")
	u, _ := url.Parse(s.URL)
	c := signal.New(u, egress.Transport([]string{egress.Address(u)}), secret)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.Write(ctx, body)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
}

func TestRestrictions(t *testing.T) {
	s := signaltest.New(t, token)
	defer s.Close()
	c, _ := client(t, s, "restriction_review")
	got, err := c.Restrictions(context.Background())
	if err != nil || len(got) != 0 || got == nil {
		t.Fatalf("%v %v", got, err)
	}
	s.Restrict("gmail:*", "drive:*")
	got, err = c.Restrictions(context.Background())
	if err != nil || len(got) != 2 || got[0] != "gmail:*" {
		t.Fatalf("%v %v", got, err)
	}
	s.NoRead = true
	if _, err := c.Restrictions(context.Background()); !errors.Is(err, signal.ErrNoRead) {
		t.Fatal(err)
	}
	for _, reply := range []string{`{"data":[{"prefix":"gmail:*"}],"next_cursor":"more"}`, `{}`, `not json`} {
		srv := egresstest.NewSignalServer(t, egresstest.Bearer("collector", token), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(reply)) }))
		u, _ := url.Parse(srv.URL)
		store := keychain.NewMemory()
		store.Put("acct", token)
		secret, _ := store.Get("acct")
		c := signal.New(u, http.DefaultTransport, secret)
		if _, err := c.Restrictions(context.Background()); !errors.Is(err, signal.ErrUnavailable) {
			t.Errorf("%s: %v", reply, err)
		}
		srv.Close()
	}
}

func TestEventOpenedAndThread(t *testing.T) {
	s := signaltest.New(t, token)
	defer s.Close()
	c, _ := client(t, s, "collector_retitle")
	ctx := context.Background()
	res, err := c.Write(ctx, []byte(`{"subject":"slack:C1:1.000001","type":"slack.mentioned","key":"k1","title":"Mentioned","open":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := c.EventOpened(ctx, res.EventID)
	if err != nil || opened.Number != 1 || opened.Title != "Mentioned" || opened.ThreadID == "" {
		t.Fatalf("%+v %v", opened, err)
	}
	// A later event on the subject lands in that thread and opens none.
	again, _ := c.Write(ctx, []byte(`{"subject":"slack:C1:1.000001","type":"slack.thread_reply","key":"k2","title":"Thread reply","open":{}}`))
	if o, err := c.EventOpened(ctx, again.EventID); err != nil || o.Number != 0 || o.ThreadID != opened.ThreadID {
		t.Fatalf("%+v %v", o, err)
	}
	th, err := c.Thread(ctx, opened.ThreadID)
	if err != nil || th.Number != 1 || th.Title != "Mentioned" || th.MergedInto != "" {
		t.Fatalf("%+v %v", th, err)
	}
	if _, err := c.EventOpened(ctx, "evt_9999"); !errors.Is(err, signal.ErrNotFound) {
		t.Fatalf("unknown event: %v", err)
	}
	// An id that is not one is never put in a path.
	if _, err := c.Thread(ctx, "../api/me"); !errors.Is(err, signal.ErrNotFound) {
		t.Fatalf("bad id: %v", err)
	}
	for _, r := range s.Requests() {
		if strings.Contains(r.Path, "..") || r.Path == "/api/me" {
			t.Fatalf("requested %s", r.Path)
		}
	}
	s.Token = "other"
	if _, err := c.Thread(ctx, opened.ThreadID); !errors.Is(err, signal.ErrUnauthorized) {
		t.Fatalf("refused key: %v", err)
	}
}

func TestCollectorLeaseCapabilityCalls(t *testing.T) {
	s := signaltest.New(t, token)
	defer s.Close()
	s.Leases = true
	c, _ := client(t, s, "collector_leases")
	for _, name := range []string{"beacon:lease:fixture", "beacon:heartbeat:fixture:source"} {
		claim, err := c.ClaimLease(t.Context(), name, "fixture-run", time.Minute)
		if err != nil || !claim.Held {
			t.Fatalf("fixture lease was not held: %+v %v", claim, err)
		}
	}
}
