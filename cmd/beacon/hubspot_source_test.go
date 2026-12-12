package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/cursor"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/hubspot"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/project"
	"github.com/CrossTerra/beacon/internal/signal/signaltest"
)

const hubSpotFixtureKey = "pat-example-test-only"
const hubSpotLocalText = "FIXTURE NOTE BODY MUST NOT LEAVE"
const hubSpotObjectPath = "/crm/objects/2026-09/"
const hubSpotOwnerPath = "/crm/owners/2026-09"

var hubSpotFixtureNow = time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

type hubSpotFixtureRoundTrip func(*http.Request) (*http.Response, error)

// Non-Signal fixture: routes HubSpot to its loopback fake; Signal uses the recorder.
func (f hubSpotFixtureRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func hubSpotFixture(t *testing.T, signalURL string, mem keychain.Store, f http.HandlerFunc) (*app, *egresstest.Recorder, *strings.Builder, *strings.Builder) {
	t.Helper()
	// Non-Signal fixture: serves HubSpot reads only.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+hubSpotFixtureKey {
			t.Error("wrong fixture credential")
		}
		w.Header().Set("Date", hubSpotFixtureNow.Format(http.TimeFormat))
		f(w, r)
	}))
	t.Cleanup(srv.Close)
	local, _ := url.Parse(srv.URL)
	sig, _ := url.Parse(signalURL)
	address := egress.Address(sig)
	allowed := []string{hubspot.Address, address}
	transport := hubSpotFixtureRoundTrip(func(req *http.Request) (*http.Response, error) {
		r := req.Clone(req.Context())
		switch egress.Address(r.URL) {
		case hubspot.Address:
			r.URL.Scheme, r.URL.Host = local.Scheme, local.Host
		case address:
			if sig.Hostname() != "127.0.0.1" {
				return nil, errors.New("fixture cannot access nonlocal Signal")
			}
		default:
			return nil, errors.New("fixture transport refused destination")
		}
		return http.DefaultTransport.RoundTrip(r)
	})
	rec := egresstest.New(t, allowed, nil)
	if sig.Hostname() == "127.0.0.1" {
		rec.TrackSignal(address, signaltest.CollectorBearers("sig-fixture"))
	}
	var out, errOut strings.Builder
	var now atomic.Int64
	now.Store(hubSpotFixtureNow.UnixNano())
	a := &app{stdin: strings.NewReader(hubSpotFixtureKey + "\n"), stdout: &out, stderr: &errOut, vaultDir: t.TempDir(),
		keychain: func() (keychain.Store, error) { return mem, nil },
		now:      func() time.Time { return time.Unix(0, now.Load()).UTC() },
		sleep:    func(ctx context.Context, d time.Duration) error { now.Add(int64(d)); return ctx.Err() },
		transport: func(allowed []string) http.RoundTripper {
			return rec.Wrap(egress.Guard(allowed, transport))
		},
	}
	return a, rec, &out, &errOut
}

type hubSpotRejectedStore struct{ keychain.Store }

func (hubSpotRejectedStore) Set(string, keychain.Secret) error { return errors.New(hubSpotFixtureKey) }

func TestSourceAddHubSpot(t *testing.T) {
	for _, tc := range []struct{ name, failure string }{
		{"success", ""}, {"mismatch", "match the portal"}, {"multiple owners", "exactly one active owner"},
		{"missing scope", "crm.objects.tickets.read"}, {"vault write fails", "could not save"}, {"custom name", "source name must be hubspot"},
		{"configured trackers", ""}, {"free text tracker", "tracked properties must be enumeration, date or datetime"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mem := keychain.NewMemory()
			var store keychain.Store = mem
			if tc.name == "vault write fails" {
				store = hubSpotRejectedStore{mem}
			}
			a, rec, out, logs := hubSpotFixture(t, "https://signal.invalid", store, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/account-info/2026-09/details":
					if tc.name == "mismatch" {
						fmt.Fprint(w, `{"portalId":13}`)
					} else {
						fmt.Fprint(w, `{"portalId":12,"uiDomain":"app.hubspot.com","timeZone":"UTC"}`)
					}
				case hubSpotOwnerPath:
					if r.Method != "GET" || r.URL.RawQuery != "email=owner%40example.test" {
						t.Error("setup owner query exceeded its scope")
					}
					row := `{"id":"42","userId":7,"email":"Owner@example.test"}`
					if tc.name == "multiple owners" {
						row += `,{"id":"43","userId":8,"email":"Owner@example.test"}`
					}
					fmt.Fprint(w, `{"results":[`+row+`]}`)
				case "/crm/properties/2026-09/contacts/lifecycle":
					kind := "enumeration"
					if tc.name == "free text tracker" {
						kind = "string"
					}
					fmt.Fprintf(w, `{"name":"lifecycle","type":%q}`, kind)
				case "/marketing/emails/2026-09":
					if tc.name != "configured trackers" || r.Method != "GET" || r.URL.Query().Get("limit") != "1" || !r.URL.Query().Has("updatedAfter") {
						t.Error("unexpected marketing email setup probe")
					}
					fmt.Fprint(w, `{"results":[]}`)
				default:
					if tc.name == "free text tracker" {
						t.Error("probed reads after unsupported tracked property")
					}
					if tc.name == "missing scope" && r.URL.Path == hubSpotObjectPath+"tickets/search" {
						w.WriteHeader(403)
						fmt.Fprint(w, `{"category":"MISSING_SCOPES","errors":[{"context":{"requiredScopes":["crm.objects.tickets.read","`+hubSpotFixtureKey+`"]}}]}`)
						return
					}
					if strings.HasPrefix(r.URL.Path, hubSpotObjectPath) {
						data, _ := io.ReadAll(r.Body)
						if r.Method != "POST" || !strings.Contains(string(data), `"properties":["hs_object_id"]`) || !strings.Contains(string(data), `"value":"0"`) {
							t.Error("setup probe could read a real record or extra properties")
						}
					}
					fmt.Fprint(w, `{"results":[]}`)
				}
			})
			path := filepath.Join(t.TempDir(), "config.yaml")
			before := []byte("# preserved on failure\nsignal: {url: https://signal.invalid}\nperson: {handle: '@operator'}\nrules: rules.yaml\nstate: state\nmode: dry-run\nsources: []\n")
			if tc.name == "configured trackers" || tc.name == "free text tracker" {
				before = []byte(strings.Replace(string(before), "sources: []", `sources:
  - kind: hubspot
    portal: 12
    account: owner@example.test
    objects: [marketing_emails]
    properties: [{object: contacts, name: lifecycle}]
    upcoming_days: 90`, 1))
			}
			must(t, os.WriteFile(path, before, 0o600))
			name := "hubspot"
			if tc.name == "custom name" {
				name = "crm"
			}
			code := a.main(t.Context(), []string{"source", "add", "hubspot", "--config", path, "--portal", "12", "--account", "owner@example.test", "--name", name})
			body, err := os.ReadFile(path)
			must(t, err)
			if strings.Contains(out.String()+logs.String()+string(body), hubSpotFixtureKey) {
				t.Fatal("credential leaked")
			}
			if tc.name == "custom name" && rec.Count() != 0 || tc.name != "custom name" && !slices.Equal(rec.Seen(), []string{hubspot.Address}) {
				t.Fatal("setup contacted an undeclared host")
			}
			if tc.failure != "" {
				if code == 0 || !strings.Contains(logs.String(), tc.failure) || !bytes.Equal(body, before) || mem.Contains("source:"+name, hubSpotFixtureKey) {
					t.Fatalf("failed setup changed state or lost reason: %d %s", code, logs.String())
				}
				return
			}
			cfg, err := config.Parse(body)
			must(t, err)
			if code != 0 || len(cfg.Sources) != 1 || cfg.Sources[0].Portal != "12" || cfg.Sources[0].SourceName() != "hubspot" ||
				cfg.Person.Identities["hubspot"] != "hubspot:owner:42" || !mem.Contains("source:hubspot", hubSpotFixtureKey) || !strings.Contains(out.String(), "portal 12, owner 42") {
				t.Fatalf("setup failed: %d %s", code, logs.String())
			}
			if b := collectorBindings(cfg)["source:hubspot"]; b.Origin != hubspot.Origin || b.Use != "read" {
				t.Fatal("key is not bound to the provider origin")
			}
			if src := cfg.Sources[0]; tc.name == "configured trackers" && (src.UpcomingDays != 90 ||
				!slices.Equal(src.Objects, []string{"marketing_emails"}) || !slices.Equal(src.Properties, []config.HubSpotProperty{{Object: "contacts", Name: "lifecycle"}})) {
				t.Fatal("key replacement changed the source settings")
			}
		})
	}
}

func TestHubSpotRunnerProjectionAndInterruptedPass(t *testing.T) {
	sig := signaltest.New(t, "sig-fixture")
	t.Cleanup(sig.Close)
	sig.Leases = true
	sig.LeaseNow = func() time.Time { return hubSpotFixtureNow }
	mem := keychain.NewMemory()
	mem.Put("source:hubspot", hubSpotFixtureKey)
	mem.Put("signal-fixture", "sig-fixture")
	var titleReads, mode atomic.Int32
	blocked := make(chan struct{}, 1)
	a, rec, out, logs := hubSpotFixture(t, sig.URL, mem, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", hubSpotFixtureNow.Add(time.Duration(mode.Load())*time.Minute).Format(http.TimeFormat))
		switch r.URL.Path {
		case "/account-info/2026-09/details":
			fmt.Fprint(w, `{"portalId":12,"uiDomain":"app.hubspot.com","timeZone":"UTC"}`)
		case hubSpotOwnerPath + "/42":
			fmt.Fprint(w, `{"id":"42","userId":7,"email":"Owner@example.test"}`)
		case hubSpotObjectPath + "tasks/search":
			fmt.Fprint(w, `{"results":[{"id":"1","updatedAt":"2026-12-11T09:59:00Z","properties":{"hubspot_owner_id":"42"}}]}`)
		case hubSpotObjectPath + "tasks/batch/read":
			data, _ := io.ReadAll(r.Body)
			if strings.Contains(string(data), "hs_task_subject") {
				titleReads.Add(1)
				fmt.Fprint(w, `{"results":[{"id":"1","properties":{"hs_task_subject":"Fixture task title"}}]}`)
				return
			}
			fmt.Fprint(w, `{"results":[{"id":"1","properties":{"hubspot_owner_id":"42","hs_task_status":"NOT_STARTED","hs_task_type":"TODO"},"propertiesWithHistory":{"hubspot_owner_id":[{"value":"42","timestamp":"2026-12-11T09:55:00Z","updatedByUserId":19}]}}]}`)
		case hubSpotObjectPath + "notes/search":
			switch mode.Load() {
			case 1:
				w.WriteHeader(500)
				fmt.Fprint(w, hubSpotLocalText)
			case 2:
				_, _ = io.Copy(io.Discard, r.Body)
				blocked <- struct{}{}
				select {
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
					t.Error("interrupted request was not canceled")
				}
			default:
				var notes []map[string]any
				for _, id := range []string{"2", "3", "4"} {
					notes = append(notes, map[string]any{
						"id": id, "updatedAt": "2026-12-11T09:59:00Z", "properties": map[string]string{"hs_note_body": `<span data-at-mention="42">` + hubSpotLocalText + `</span>`},
					})
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"results": notes})
			}
		default:
			if !strings.HasPrefix(r.URL.Path, "/crm/associations/2026-09/notes/") {
				t.Errorf("unexpected fixture request %s", r.URL.Path)
			}
			fmt.Fprint(w, `{"results":[]}`)
		}
	})
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	rulesPath := filepath.Join(dir, "rules.yaml")
	state := filepath.Join(dir, "state")
	must(t, os.WriteFile(cfg, []byte("signal: {url: "+sig.URL+", keychain_account: signal-fixture}\n"+`
person: {handle: '@operator', identities: {hubspot: 'hubspot:owner:42'}}
rules: rules.yaml
state: state
mode: send
sources:
  - {kind: hubspot, portal: 12, account: owner@example.test, objects: [tasks, notes]}
`), 0o600))
	must(t, os.WriteFile(rulesPath, []byte(`rules:
  - name: matches-no-title-items
    match: {source: hubspot, type: completed}
    tier: hold
    fields: [title]
  - name: only-task-ids
    match: {source: hubspot, type: assigned}
    tier: send
    fields: [object_id]
  - name: only-one-note
    match: {source: hubspot, type: mentioned, fields: {object_id: "2"}}
    tier: send
    fields: [object_id]
  - name: hold-another-note
    match: {source: hubspot, type: mentioned, fields: {object_id: "3"}}
    tier: hold
    fields: [object_id]
`), 0o600))
	run := func(ctx context.Context, cmd string, args ...string) int {
		return a.main(ctx, append([]string{cmd, "--config", cfg}, args...))
	}
	if run(t.Context(), "egress") != 0 {
		t.Fatal(logs.String())
	}
	var listed []string
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		listed = append(listed, strings.Fields(line)[0])
	}
	if run(t.Context(), "run", "--first") != 0 || run(t.Context(), "accept-first", "hubspot") != 0 || run(t.Context(), "run", "--once") != 0 {
		t.Fatalf("runner failed: %s %s", out.String(), logs.String())
	}
	if !slices.Equal(listed, rec.Seen()) || titleReads.Load() != 0 {
		t.Fatalf("egress or title gate mismatch: %v vs %v, title reads %d", listed, rec.Seen(), titleReads.Load())
	}
	var sent []project.Body
	for _, event := range sig.Events() {
		var body project.Body
		must(t, json.Unmarshal(event.Body, &body))
		if strings.HasPrefix(body.Type, "hubspot.") {
			sent = append(sent, body)
		}
		if bytes.Contains(event.Body, []byte(hubSpotLocalText)) {
			t.Fatal("note body reached Signal")
		}
	}
	if len(sent) != 2 {
		t.Fatalf("default deny: sent %d HubSpot items, want the task and one note\n%s\n%s", len(sent), out.String(), logs.String())
	}
	gotFields, _ := sent[0].Metadata["fields"].(map[string]any)
	if sent[0].Title != "Assigned" || sent[0].Type != "hubspot.assigned" || len(sent[0].Metadata) != 1 ||
		len(gotFields) != 1 || gotFields["object_id"] != "1" || sent[0].By != nil || sent[0].State != nil {
		t.Fatalf("projection does not contain exactly the requested field: %+v", sent)
	}
	note := sent[1]
	noteFields, _ := note.Metadata["fields"].(map[string]any)
	if note.Type != "hubspot.mentioned" || note.Title != "Mentioned" || note.Body != "" || len(note.Metadata) != 2 ||
		note.Metadata["native"] != "hubspot:note:2" || len(noteFields) != 1 || noteFields["object_id"] != "2" {
		t.Fatal("note projection differs from its explicit fields and opaque native ID")
	}
	readCursor := func() []byte {
		st, err := cursor.Read(state)
		must(t, err)
		data, ok := st.Get("hubspot")
		if !ok {
			t.Fatal("missing committed cursor")
		}
		return data
	}
	before := readCursor()
	if string(before) != hubSpotFixtureNow.Format(time.RFC3339) {
		t.Fatalf("wrong initial cursor: %s", before)
	}
	mode.Store(1)
	_ = run(t.Context(), "run", "--once")
	if !bytes.Equal(readCursor(), before) {
		t.Fatal("failed pass committed a different cursor")
	}
	mode.Store(2)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan int, 1)
	go func() { done <- run(ctx, "run", "--once") }()
	select {
	case <-blocked:
		cancel()
	case <-time.After(5 * time.Second):
		cancel()
		<-done
		t.Fatal("pass did not reach the blocked read")
	}
	<-done
	if !bytes.Equal(readCursor(), before) {
		t.Fatal("interrupted pass committed a different cursor")
	}
	must(t, os.WriteFile(rulesPath, []byte(`rules:
  - name: task-title
    match: {source: hubspot, type: assigned, addressed: true}
    tier: hold
    fields: [title]
`), 0o600))
	mode.Store(3)
	if run(t.Context(), "run", "--once", "--dry-run") != 0 || titleReads.Load() != 1 {
		t.Fatalf("listing title did not enable a title read: %s %s", out.String(), logs.String())
	}
	written, err := os.ReadFile(filepath.Join(state, "outbox.jsonl"))
	must(t, err)
	if bytes.Contains(written, []byte(hubSpotLocalText)) || strings.Contains(logs.String()+out.String(), hubSpotLocalText) || strings.Contains(logs.String()+out.String(), hubSpotFixtureKey) {
		t.Fatal("local body or credential leaked")
	}
}
