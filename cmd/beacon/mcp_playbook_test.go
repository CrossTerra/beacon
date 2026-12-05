package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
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
		case 2:
			return nil, 403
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
	mode.Store(2)
	if out, _ := requestPlaybook(t, c); out["status"] != "playbook_unavailable" {
		t.Fatal("served cache on a refusal")
	}
	c.finish(t)
	s.Close() // next MCP process must recover the binding locally while Signal is down
	c = startMCPTest(t, t.Context(), dir)
	cached, _ = requestPlaybook(t, c)
	assertSessionProvenance(t, cached, "cache", fixtureOrgManifest)
	assertSessionProvenance(t, requestRoutine(t, c), "cache", fixtureOrgManifest)
	c.finish(t)

	for _, binding := range []playbookBinding{{"https://elsewhere.invalid", checkPerson, pairingActor}, {s.URL, checkApp, pairingActor}} {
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

func TestMCPPlaybookFYIsFirst(t *testing.T) {
	s := playbookMCPFixture(t, func(tool string, _ map[string]any) (any, int) {
		v, _ := mcpDecode([]byte(sessionFixtureReply(tool)))
		return v, 0
	})
	dir := mcpTestInstallation(t, s.URL, false)
	id := "evt_01m6a6ft00e81840g208104001"
	sessionTestSocket(t, dir, actsocket.Options{ReleaseFYIs: func(_ context.Context, origin, person string) ([]approval.ReleaseFYI, error) {
		if origin != s.URL || person != checkPerson {
			t.Errorf("wrong FYI binding: %q %q", origin, person)
		}
		return []approval.ReleaseFYI{{ID: id, Scope: "org", Release: 1, ReleasedAt: signalSetupTime}}, nil
	}})
	c := startMCPTest(t, t.Context(), dir)
	_, text := requestPlaybook(t, c)
	if !strings.Contains(text, `"now":{"playbook_fyis":`) || !strings.Contains(text, approval.ReleaseFYIPath+"#"+id) || !strings.Contains(text, `"open_asks":`) {
		t.Fatalf("FYIs not first or link missing: %s", text)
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
