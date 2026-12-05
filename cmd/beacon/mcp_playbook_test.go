package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
)

const fixtureOrgManifest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const fixtureRoleManifest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func sessionJSON(obj any) string {
	b, _ := json.Marshal(obj)
	return string(b)
}

func sessionFixturePlaybook(core string, docs []playbookDocument) map[string]any {
	if docs == nil {
		docs = []playbookDocument{{"find-work", "Find work", "Read the queue", "org"}}
	}
	return map[string]any{"release": 1, "manifest_sha256": fixtureOrgManifest,
		"cores": []map[string]any{{"scope": "org", "text": core}}, "rules": []any{}, "documents": docs,
		"pending": []any{map[string]any{"title": "omit this"}}}
}

func sessionFixtureRoutine(text string, role bool) map[string]any {
	scope, release, manifest := "org", 1, fixtureOrgManifest
	if role {
		scope, release, manifest = engineeringScope, 2, fixtureRoleManifest
	}
	return map[string]any{"release": release, "manifest_sha256": manifest, "scope": scope,
		"document": map[string]any{"name": "find-work", "scope": scope, "text": text, "sha256": fixtureOrgManifest}}
}

func fixturePlaybookReader(core string, docs []playbookDocument, routine string) playbookReader {
	return playbookReader{read: func(_ context.Context, tool string, _ map[string]any) (map[string]any, mcpFailure) {
		if tool == "get_playbook" {
			return sessionFixturePlaybook(core, docs), mcpFailure{}
		}
		return sessionFixtureRoutine(routine, false), mcpFailure{}
	}}
}

func assertSessionProvenance(t *testing.T, out approval.Object, source, manifest string) {
	t.Helper()
	if out["source"] != source || out["stale"] != (source == "cache") || out["manifest_sha256"] != manifest {
		t.Fatalf("wrong provenance: %v", out)
	}
	var served []byte
	switch {
	case out["core"] != nil:
		served = []byte(sessionJSON(approval.Object{"core": out["core"], "routines": out["routines"]}))
	case out["text"] != nil:
		served = []byte(out["text"].(string))
	default:
		if _, present := out["served_sha256"]; present || out["status"] != "not_published" {
			t.Fatalf("unexpected provenance for no published content: %v", out)
		}
		return
	}
	if want := fmt.Sprintf("sha256:%x", sha256.Sum256(served)); out["served_sha256"] != want {
		t.Fatalf("wrong served hash: got %v want %s", out["served_sha256"], want)
	}
}

func playbookMCPFixture(t *testing.T, reply func(string, map[string]any) (any, int)) *mcpTestSignal {
	t.Helper()
	return newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
		var call struct {
			ID     any
			Method string
			Params struct {
				Name      string
				Arguments map[string]any
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
			t.Error(err)
			return
		}
		if call.Method == "initialize" {
			fmt.Fprint(w, sessionInitReply)
			return
		}
		obj, status := reply(call.Params.Name, call.Params.Arguments)
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		sessionWriteReply(w, call.ID, sessionJSON(obj), false)
	})
}

func requestPlaybook(t *testing.T, c mcpTestClient) (approval.Object, string) {
	t.Helper()
	c.send(t, sessionCall)
	out, text := sessionToolReply(t, c)
	return out["playbook"].(approval.Object), text
}

func requestRoutine(t *testing.T, c mcpTestClient) approval.Object {
	t.Helper()
	c.send(t, mcpRulesRequest(t, mcpGetRoutine, approval.Object{"name": "find-work"}))
	out, _ := sessionToolReply(t, c)
	return out
}

func TestMCPPlaybookScopes(t *testing.T) {
	for _, member := range []bool{false, true} {
		t.Run(fmt.Sprint(member), func(t *testing.T) {
			manifest, body := fixtureOrgManifest, "organization routine"
			p := sessionFixturePlaybook("organization core", nil)
			p["rules"] = []map[string]any{{"scope": "org", "text": "organization rule"}}
			if member {
				manifest, body = fixtureRoleManifest, "engineering routine"
				p["role"] = map[string]any{"release": 2, "manifest_sha256": fixtureRoleManifest}
				p["cores"] = append(p["cores"].([]map[string]any), map[string]any{"scope": engineeringScope, "text": "engineering core"})
				p["rules"] = append(p["rules"].([]map[string]any), map[string]any{"scope": engineeringScope, "text": "engineering rule"})
				p["documents"] = []playbookDocument{{"find-work", "Engineering override", "Read engineering work", engineeringScope}}
			}
			s := playbookMCPFixture(t, func(tool string, args map[string]any) (any, int) {
				if tool == "get_routine" {
					if args["release"] != float64(1) || member && args["role_release"] != float64(2) || !member && args["role_release"] != nil {
						t.Errorf("wrong pins: %v", args)
					}
					return sessionFixtureRoutine(body, member), 0
				}
				return p, 0
			})
			c := startMCPTest(t, t.Context(), mcpTestInstallation(t, s.URL, false))
			out, text := requestPlaybook(t, c)
			assertSessionProvenance(t, out, "signal", fixtureOrgManifest)
			if !strings.Contains(text, "organization rule") || strings.Contains(text, "engineering core") != member ||
				strings.Contains(text, "Engineering override") != member || strings.Contains(text, "engineering rule") != member {
				t.Fatalf("wrong overlay: %s", text)
			}
			doc := requestRoutine(t, c)
			assertSessionProvenance(t, doc, "signal", manifest)
			if doc["text"] != body || doc["sha256"] != fixtureOrgManifest {
				t.Fatalf("wrong routine: %v", doc)
			}
			c.finish(t)
		})
	}
}

func TestMCPPlaybookOfflineAndNoRelease(t *testing.T) {
	var mode atomic.Int32
	core := strings.Repeat("é", 1999) + "🦉 and more"
	s := playbookMCPFixture(t, func(tool string, _ map[string]any) (any, int) {
		switch mode.Load() {
		case 1:
			return nil, 503
		}
		if tool == "get_routine" {
			return sessionFixtureRoutine("Cached procedure", false), 0
		}
		return sessionFixturePlaybook(core, nil), 0
	})
	dir := mcpTestInstallation(t, s.URL, false)
	c := startMCPTest(t, t.Context(), dir)
	out, _ := requestPlaybook(t, c)
	assertSessionProvenance(t, out, "signal", fixtureOrgManifest)
	if text := out["core"].(string); !utf8.ValidString(text) || text != strings.Repeat("é", 1999) || out["core_truncated"] != true {
		t.Fatalf("not truncated on a UTF-8 boundary: %d bytes", len(text))
	}
	assertSessionProvenance(t, requestRoutine(t, c), "signal", fixtureOrgManifest)
	_, err := approval.CheckPrivate(filepath.Join(dir, playbookCacheName), 0600)
	must(t, err)
	mode.Store(1)
	cached, _ := requestPlaybook(t, c)
	assertSessionProvenance(t, cached, "cache", fixtureOrgManifest)
	if cached["release"] != int64(1) || cached["served_sha256"] != out["served_sha256"] {
		t.Fatalf("cached release changed: %v", cached)
	}
	assertSessionProvenance(t, requestRoutine(t, c), "cache", fixtureOrgManifest)
	c.finish(t)
	s.Close() // next MCP process must recover the binding locally while Signal is down
	c = startMCPTest(t, t.Context(), dir)
	cached, _ = requestPlaybook(t, c)
	assertSessionProvenance(t, cached, "cache", fixtureOrgManifest)
	assertSessionProvenance(t, requestRoutine(t, c), "cache", fixtureOrgManifest)
	c.finish(t)

	for _, binding := range []playbookBinding{{"https://elsewhere.invalid", checkPerson, pairingActor}, {s.URL, checkApp, pairingActor}, {s.URL, checkPerson, checkApp}} {
		reader := playbookReader{dir: dir, binding: binding, offline: true}
		if out := sessionPlaybook(t.Context(), reader); out["status"] != "playbook_unavailable" {
			t.Fatalf("served foreign cache: %v", out)
		}
	}
	empty := playbookMCPFixture(t, func(string, map[string]any) (any, int) {
		return map[string]any{"release": 0, "manifest_sha256": fixtureOrgManifest, "cores": []any{}, "rules": []any{}, "documents": []any{}}, 0
	})
	c = startMCPTest(t, t.Context(), mcpTestInstallation(t, empty.URL, false))
	out, _ = requestPlaybook(t, c)
	assertSessionProvenance(t, out, "signal", fixtureOrgManifest)
	if out["status"] != "not_published" || out["message"] != "No playbook published yet." || out["error"] != nil {
		t.Fatalf("empty release should not be an error: %v", out)
	}
	c.finish(t)
}

func TestPlaybookCacheEvictionClassification(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure mcpFailure
		evict   bool
	}{
		{"transport 401", mcpHTTPFailure(http.StatusUnauthorized), true},
		{"verified identity mismatch", mcpFailure{reason: mcpIdentityMismatch}, true},
		{"tool HTTP 403", mcpHTTPFailure(http.StatusForbidden), false},
		{"404", mcpHTTPFailure(http.StatusNotFound), false},
		{"409", mcpHTTPFailure(http.StatusConflict), false},
		{"5xx", mcpHTTPFailure(http.StatusServiceUnavailable), false},
		{"timeout", mcpFailure{reason: mcpUnreachable}, false},
		{"local binding missing", mcpFailure{reason: mcpNotPaired}, false},
		{"local conflict", mcpFailure{reason: mcpConflict}, false},
		{"forwarded tool error 403", mcpToolFailure(map[string]any{"status": json.Number("403")}), false},
		{"forwarded tool error 401", mcpToolFailure(map[string]any{"status": json.Number("401")}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.failure.evictsPlaybook(); got != tc.evict {
				t.Errorf("evictsPlaybook() = %v, want %v", got, tc.evict)
			}
		})
	}
}

func TestMCPPlaybookCacheAfterRefusal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		cold   bool
		evict  bool
	}{
		{"unauthorized", 401, false, true}, {"forbidden", 403, false, false},
		{"verification unauthorized", 401, true, true}, {"verification refusal", 403, true, false},
		{"identity mismatch", 0, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var refuse atomic.Bool
			s := playbookMCPFixture(t, func(string, map[string]any) (any, int) {
				if refuse.Load() {
					return nil, tc.status
				}
				return sessionFixturePlaybook("Cached rule", nil), 0
			})
			dir := mcpTestInstallation(t, s.URL, false)
			reader := playbookReader{dir: dir, binding: playbookBinding{s.URL, checkPerson, pairingActor}}
			c := startMCPTest(t, t.Context(), dir)
			out, _ := requestPlaybook(t, c)
			assertSessionProvenance(t, out, "signal", fixtureOrgManifest)
			prior := reader.load()
			if !prior.Snapshot.published() {
				t.Fatal("fixture did not cache the release")
			}
			if tc.cold {
				c.finish(t)
				c = startMCPTestWithTransport(t, t.Context(), dir, func([]string) http.RoundTripper {
					return signalCheckTransport(func(r *http.Request) (*http.Response, error) {
						if r.Method != http.MethodGet || r.URL.Path != "/api/me" {
							t.Error("unexpected verification request")
						}
						body, status := "", tc.status
						if status == 0 {
							me := mcpTestMe()
							me["actor"].(approval.Object)["works_for"] = checkApp
							body, status = sessionJSON(me), 200
						}
						return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
					})
				})
			} else {
				refuse.Store(true)
			}
			if out, _ := requestPlaybook(t, c); out["status"] != "playbook_unavailable" {
				t.Fatal("served cache on refusal")
			}
			c.finish(t)
			if tc.evict {
				// Simulate a second MCP process completing a read started before refusal.
				reader.save(prior.Generation, prior.Snapshot, "", playbookRoutine{})
				if _, err := os.Lstat(filepath.Join(dir, playbookCacheName)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("revoked cache was not removed: %v", err)
				}
			}
			s.Close()
			c = startMCPTest(t, t.Context(), dir)
			out, _ = requestPlaybook(t, c)
			if !tc.evict {
				assertSessionProvenance(t, out, "cache", fixtureOrgManifest)
			} else if out["status"] != "playbook_unavailable" {
				t.Fatal("restarted offline session served a revoked release")
			}
			c.finish(t)
		})
	}
}

func TestMCPForwardedToolErrorsKeepOfflinePlaybook(t *testing.T) {
	s := newMCPTestSignal(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
		var call struct {
			ID     any
			Params struct{ Name string }
		}
		if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
			t.Error(err)
			return
		}
		switch call.Params.Name {
		case "get_playbook":
			sessionWriteReply(w, call.ID, sessionJSON(sessionFixturePlaybook("Cached rule", nil)), false)
		case "list_people":
			w.WriteHeader(http.StatusForbidden)
		case "get_thread_context":
			sessionWriteReply(w, call.ID, `{"status":403}`, true)
		case "get_event":
			sessionWriteReply(w, call.ID, `{"status":401}`, true)
		default:
			t.Error("unexpected Signal tool")
		}
	})
	dir := mcpTestInstallation(t, s.URL, false)
	c := startMCPTest(t, t.Context(), dir)
	out, _ := requestPlaybook(t, c)
	assertSessionProvenance(t, out, "signal", fixtureOrgManifest)
	for _, name := range []string{"list_people", "get_thread_context", "get_event"} {
		c.send(t, mcpRulesRequest(t, name, approval.Object{}))
		if reply := c.receive(t); !strings.Contains(reply, `"status":403`) && !strings.Contains(reply, `"isError":true`) {
			t.Fatalf("expected an upstream error for %s, got %s", name, reply)
		}
	}
	c.finish(t)
	s.Close()
	c = startMCPTest(t, t.Context(), dir)
	out, _ = requestPlaybook(t, c)
	assertSessionProvenance(t, out, "cache", fixtureOrgManifest)
	c.finish(t)
}

func TestMCPPlaybookInvalidCacheDoesNotBreakSession(t *testing.T) {
	s := playbookMCPFixture(t, func(string, map[string]any) (any, int) { return nil, 503 })
	dir := mcpTestInstallation(t, s.URL, false)
	sessionTestSocket(t, dir, actsocket.Options{})
	c := startMCPTest(t, t.Context(), dir)
	snapshot := playbookSnapshot{Org: playbookManifest{1, fixtureOrgManifest}, Core: "Valid core"}
	for _, tc := range []struct {
		name    string
		corrupt func(*playbookCache)
	}{
		{"raw core budget", func(c *playbookCache) { c.Snapshot.Core = strings.Repeat("a", sessionLimit+1) }},
		{"encoded core budget", func(c *playbookCache) { c.Snapshot.Core = strings.Repeat("<", 3000) }},
		{"manifest", func(c *playbookCache) { c.Snapshot.Org.Hash = "invalid" }},
		{"role manifest", func(c *playbookCache) { c.Snapshot.Role = &playbookManifest{1, "bad"} }},
		{"index name", func(c *playbookCache) { c.Snapshot.Documents = []playbookDocument{{Name: "../local", Scope: "org"}} }},
		{"routine name", func(c *playbookCache) {
			c.Routines["../local"] = playbookRoutine{playbookManifest: snapshot.Org, Scope: "org", Hash: fixtureOrgManifest}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := playbookCache{Binding: playbookBinding{s.URL, checkPerson, pairingActor}, Snapshot: snapshot, Routines: make(map[string]playbookRoutine)}
			tc.corrupt(&cache)
			must(t, approval.WritePrivate(filepath.Join(dir, playbookCacheName), []byte(sessionJSON(cache))))
			playbook, text := requestPlaybook(t, c)
			if playbook["status"] != "playbook_unavailable" || !strings.Contains(text, `"machine":`) || len(text) > sessionLimit {
				t.Fatal("invalid cache was used or failed the entire session")
			}
		})
	}
	c.finish(t)
}

func TestSessionPlaybookServedHashGolden(t *testing.T) {
	p := playbookSnapshot{Org: playbookManifest{1, fixtureOrgManifest}, Core: "Read <A> & B\n\u2028", Documents: []playbookDocument{
		{"core", "Core", "Already served", "org"},
		{"find-work", "Café", `Open "queue"`, "org"},
	}}
	const want = "sha256:52b3cc00df3f4e57dc6efa9c231b2b30f89021bb6e2ced76708257cc4623d96c"
	for _, offline := range []bool{false, true} {
		out := p.result(offline)
		if out["served_sha256"] != want || len(out["routines"].([]approval.Object)) != 1 {
			t.Fatalf("wrong golden digest or duplicate core in index: %v", out)
		}
	}
}

func TestMCPPlaybookFYIsFirst(t *testing.T) {
	s := playbookMCPFixture(t, func(tool string, _ map[string]any) (any, int) {
		v, _ := mcpDecode([]byte(sessionFixtureReply(tool)))
		return v, 0
	})
	dir := mcpTestInstallation(t, s.URL, false)
	var fyis []approval.ReleaseFYI
	for i := 1; i <= 9; i++ {
		fyis = append(fyis, approval.ReleaseFYI{ID: fmt.Sprintf("evt_01m6a6ft00e81840g2081040%02d", i), Scope: "org", Release: int64(i), ReleasedAt: signalSetupTime})
	}
	sessionTestSocket(t, dir, actsocket.Options{PlaybookSessionMatches: func(origin, person string) bool {
		return origin == s.URL && person == checkPerson
	}, PlaybookInbox: func() (approval.PlaybookInbox, bool) {
		return approval.PlaybookInbox{FYIs: fyis}, true
	}})
	c := startMCPTest(t, t.Context(), dir)
	c.send(t, sessionCall)
	out, text := sessionToolReply(t, c)
	section := out["now"].(approval.Object)["playbook_fyis"].(approval.Object)
	items := section["items"].([]any)
	if !strings.Contains(text, `"now":{"playbook_fyis":`) || strings.Count(text, approval.ReleaseFYIPath) != 1 ||
		len(items) <= 2 || section["items_truncated"] != true || sessionSize(section) > sessionFYIBudget ||
		items[0].(approval.Object)["id"] != fyis[0].ID || items[0].(approval.Object)["title"] != "org release 1" {
		t.Fatalf("FYIs not first, compact and bounded: %s", text)
	}
	for _, binding := range []playbookBinding{{"https://elsewhere.invalid", checkPerson, pairingActor}, {s.URL, checkApp, pairingActor}} {
		if out := sessionReleaseFYIs(t.Context(), playbookReader{dir: dir, binding: binding}); out["status"] != "unavailable" {
			t.Fatalf("mismatched session binding received owner FYIs: %v", out)
		}
	}
	c.finish(t)
}

func TestMCPPlaybookColdVerificationDeadline(t *testing.T) {
	const fakeOrigin = "http://127.0.0.1:1" // the injected transport never dials
	dir := mcpTestInstallation(t, fakeOrigin, false)
	var calls atomic.Int32
	var canceled atomic.Bool
	c := startMCPTestWithTransport(t, t.Context(), dir, func([]string) http.RoundTripper {
		return signalCheckTransport(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			deadline, ok := r.Context().Deadline()
			if r.Method != http.MethodGet || r.URL.String() != fakeOrigin+"/api/me" || !ok || time.Until(deadline) > sessionTimeout/2 {
				t.Error("cold session did not use its shorter identity-read deadline")
				return nil, context.Canceled
			}
			<-r.Context().Done()
			canceled.Store(r.Context().Err() == context.DeadlineExceeded)
			return nil, r.Context().Err()
		})
	})
	c.send(t, strings.Replace(sessionCall, `"id":2,`, "", 1)) // a local notification must not verify
	out, _ := requestPlaybook(t, c)                           // no initialize: the first tool call verifies the assistant
	if out["status"] != "playbook_unavailable" || !canceled.Load() || calls.Load() != 1 {
		t.Fatalf("expected a degraded session after bounded verification: %v", out)
	}
	c.finish(t)
}
