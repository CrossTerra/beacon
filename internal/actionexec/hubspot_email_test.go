package actionexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

const (
	hubFixtureRead    = "hubspot-synthetic-read-key"
	hubFixtureWrite   = "hubspot-synthetic-write-key"
	hubFixtureContent = `{"widgets" : {"copy" : {"html" : "<p>[HOOK]</p>", "unchanged" : "  \u2764  ", "weight" : 1.2300e+02}, "footer" : {"html":"<p>[LEFT]</p>"}}}`
)

type hubFixture struct {
	t                                       *testing.T
	at                                      time.Time
	j                                       *approval.Journal
	proposal, name, subject, mode, template string
	content                                 json.RawMessage
	clones, patches, lists                  int
	lastWrite                               *http.Request
}

func (f *hubFixture) trip(r *http.Request) (*http.Response, error) {
	t := f.t
	if r.URL.Host != "api.hubapi.com" || r.URL.Scheme != "https" {
		t.Fatal("unexpected origin")
	}
	key := r.Header.Get("Authorization")
	if key != "Bearer "+hubFixtureRead && key != "Bearer "+hubFixtureWrite {
		t.Fatal("unexpected credential binding")
	}
	write := key == "Bearer "+hubFixtureWrite
	switch {
	case r.Method == "GET" && r.URL.Path == hubDetails:
		portal := 123
		if f.mode == "different-portal" {
			portal++
		}
		return gmailJSON(200, map[string]any{"portalId": portal, "uiDomain": "app-eu1.hubspot.com"}), nil
	case r.Method == "GET" && r.URL.Path == hubEmails+"/42":
		if f.mode == "missing" {
			return gmailJSON(404, nil), nil
		}
		updated := f.at
		if f.mode == "changed" && write {
			updated = updated.Add(time.Second)
		}
		content := hubFixtureContent
		if f.template != "" {
			content = f.template
		}
		state := "DRAFT"
		if f.mode == "non-draft" {
			state = "SCHEDULED"
		}
		return hubRawJSON(200, `{"id":"42","name":"Template <display only>","state":"`+state+`","updatedAt":"`+updated.Format(time.RFC3339Nano)+`","content":`+content+`}`), nil
	case r.Method == "POST" && r.URL.Path == hubClone:
		if !write || r.GetBody != nil {
			t.Fatal("clone was not one-shot with the write key")
		}
		f.lastWrite = r
		f.clones++
		var in map[string]string
		noGoogleError(t, json.NewDecoder(r.Body).Decode(&in))
		v, _, err := f.j.Get(f.proposal, f.at)
		noGoogleError(t, err)
		if len(in) != 2 || in["id"] != "42" || in["cloneName"] != f.name || v.HubSpotCloneAt.IsZero() {
			t.Fatal("wrong clone body or missing durable marker")
		}
		f.content = json.RawMessage(hubFixtureContent)
		if strings.HasPrefix(f.mode, "lost-") {
			return nil, errors.New(hubFixtureWrite)
		}
		return gmailJSON(200, map[string]string{"id": "84"}), nil
	case r.Method == "GET" && r.URL.Path == hubEmails+"/84":
		if write != (f.patches == 0) {
			t.Fatal("clone verification used the wrong key")
		}
		content := f.content
		if f.mode == "clone-unsupported" {
			content = json.RawMessage(`{"html":"[HOOK] [HOOK]"}`)
		}
		if f.mode == "altered" && f.patches != 0 {
			content = bytes.Replace(content, []byte(`\u2764`), []byte(`changed`), 1)
		}
		name, _ := json.Marshal(f.name)
		subject, _ := json.Marshal(f.subject)
		return hubRawJSON(200, `{"id":"84","name":`+string(name)+`,"state":"DRAFT","clonedFrom":"42","subject":`+string(subject)+`,"content":`+string(content)+`}`), nil
	case r.Method == "PATCH" && r.URL.Path == hubEmails+"/84":
		if !write || r.GetBody != nil {
			t.Fatal("patch was not one-shot with the write key")
		}
		f.lastWrite = r
		f.patches++
		v, _, err := f.j.Get(f.proposal, f.at)
		noGoogleError(t, err)
		var in map[string]json.RawMessage
		noGoogleError(t, json.NewDecoder(r.Body).Decode(&in))
		noGoogleError(t, json.Unmarshal(in["subject"], &f.subject))
		f.content = in["content"]
		if len(in) != 2 || v.HubSpotPatch.ID != "84" || f.subject != "Fresh subject" ||
			!bytes.Contains(f.content, []byte(`"unchanged" : "  \u2764  ", "weight" : 1.2300e+02`)) ||
			!bytes.Contains(f.content, []byte(`\u0026lt;tip\u0026gt;\u003cbr\u003enext`)) {
			t.Fatal("wrong patch body or missing durable marker")
		}
		if f.mode == "patch-failed" {
			return gmailJSON(422, map[string]string{"message": hubFixtureWrite}), nil
		}
		return gmailJSON(200, map[string]string{"id": "84"}), nil
	case r.Method == "GET" && r.URL.Path == hubEmails:
		f.lists++
		results := []map[string]any{}
		q := r.URL.Query()
		if q.Get("limit") == "1" {
			return gmailJSON(200, map[string]any{"results": results}), nil
		}
		if write || q.Get("updatedAfter") != f.at.Format(time.RFC3339Nano) {
			t.Fatal("read-back wasn't a bounded unattended list")
		}
		if f.mode != "lost-none" {
			results = append(results, map[string]any{"id": "84", "name": f.name, "state": "DRAFT", "updatedAt": f.at.Add(time.Second)})
		}
		if f.mode == "lost-ambiguous" {
			results = append(results, map[string]any{"id": "85", "name": f.name, "state": "DRAFT", "updatedAt": f.at.Add(time.Second)})
		}
		total := len(results)
		if f.mode == "lost-incomplete" {
			total++
		}
		return gmailJSON(200, map[string]any{"results": results, "total": total}), nil
	default:
		t.Fatalf("unexpected HubSpot route: %s %s", r.Method, r.URL.Path)
	}
	return nil, nil
}

func hubRawJSON(status int, raw string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw))}
}

func (f *hubFixture) handler(dir string) *hubSpotHandler {
	// tripFunc is the existing annotated provider-only transport fixture.
	p, err := New(Settings{HubSpot: &HubSpotSettings{Portal: 123, Account: "owner@example.test"}}, dir, func() time.Time { return f.at }, func([]string) http.RoundTripper { return tripFunc(f.trip) })
	noGoogleError(f.t, err)
	return p.hubSpot
}

func hubFixtureReq() approval.Request {
	return approval.Request{Type: approval.HubSpotDraft, Agent: "fixture", Reason: "fixture", Params: approval.Object{"template_id": int64(42), "name": "Weekly", "subject": "Fresh subject", "replacements": []any{approval.Object{"find": "[HOOK]", "text": "<tip>\nnext"}}}}
}

func TestHubSpotDraftDispatch(t *testing.T) {
	for _, tc := range []struct {
		mode, status, reason   string
		clones, patches, lists int
	}{
		{"success", "executed", "", 1, 1, 0},
		{"changed", "failed", "template_changed", 0, 0, 0},
		{"patch-failed", "partial", "partial", 1, 1, 0},
		{"altered", "partial", "partial", 1, 1, 0},
		{"clone-unsupported", "partial", "partial", 1, 0, 0},
		{"lost-unique", "partial", "partial", 1, 0, 1},
		{"lost-none", "outcome_unknown", "", 1, 0, 1},
		{"lost-ambiguous", "outcome_unknown", "", 1, 0, 1},
		{"lost-incomplete", "outcome_unknown", "", 1, 0, 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			at := time.Date(2026, 9, 7, 10, 0, 0, 0, time.UTC)
			dir := t.TempDir()
			noGoogleError(t, os.Chmod(dir, 0o700))
			j, err := approval.OpenJournal(dir, at, "")
			noGoogleError(t, err)
			defer j.Close()
			f := &hubFixture{t: t, at: at, j: j, mode: tc.mode}
			h := f.handler(dir)
			h.read = func() (keychain.Secret, error) { return keychain.FromString(hubFixtureRead) }
			req := hubFixtureReq()
			place, err := h.place(t.Context(), req)
			noGoogleError(t, err)
			p, err := j.AddHubSpotDraft(req, approval.PeerLabel{}, at, place)
			noGoogleError(t, err)
			res, err := h.Resolve(t.Context(), p)
			noGoogleError(t, err)
			if res.HubSpotReview.TemplateName != "Template <display only>" || len(res.HubSpotReview.Leftover) != 1 || res.HubSpotReview.Leftover[0] != "[LEFT]" {
				t.Fatal("wrong provider display context")
			}
			f.proposal, f.name = p.ID, res.HubSpotReview.CloneName
			frozen, err := res.Freeze(p, "")
			noGoogleError(t, err)
			noGoogleError(t, j.ReserveHubSpotDraft(frozen, at, 10))
			noGoogleError(t, j.ApproveAll([]approval.Frozen{frozen}, []byte{1}, nil, at))
			v, err := j.StartAsserted(p.ID, at)
			noGoogleError(t, err)
			write, err := keychain.FromString(hubFixtureWrite)
			noGoogleError(t, err)
			noGoogleError(t, h.Run(t.Context(), j, v, write))
			v, _, err = j.Get(p.ID, at)
			noGoogleError(t, err)
			if v.Status != tc.status || f.clones != tc.clones || f.patches != tc.patches || f.lists != tc.lists {
				t.Fatalf("got %s; clone=%d patch=%d list=%d", v.Status, f.clones, f.patches, f.lists)
			}
			if v.Outcome != nil && v.Outcome.Error != tc.reason {
				t.Fatalf("unexpected reason %s", v.Outcome.Error)
			}
			if (tc.status == "partial" || tc.status == "executed") && (v.Outcome == nil || v.Outcome.Native != "hubspot:email:84") {
				t.Fatal("draft receipt omitted")
			}
			if tc.mode == "clone-unsupported" && v.Outcome.Evidence != "placeholder_unsupported" {
				t.Fatal("missing clone refusal")
			}
			if keychain.ActionToken(write) || f.lastWrite != nil && f.lastWrite.Header.Get("Authorization") != "" {
				t.Fatal("retained write secret")
			}
			b, err := os.ReadFile(filepath.Join(dir, "journal.log"))
			noGoogleError(t, err)
			for _, forbidden := range []string{hubFixtureRead, hubFixtureWrite, "Template <display only>", "[LEFT]"} {
				if bytes.Contains(b, []byte(forbidden)) {
					t.Fatal("journal contains credentials or provider display context")
				}
			}
			noGoogleError(t, h.Reconcile(t.Context(), j, p.ID))
			if f.clones != tc.clones || f.patches != tc.patches {
				t.Fatal("read-back re-executed a write")
			}
		})
	}
}

func TestHubSpotIntakeRefusals(t *testing.T) {
	for _, tc := range []struct{ name, mode, content, code string }{
		{"missing template", "missing", "", "template_not_found"},
		{"not a draft", "non-draft", "", "template_not_draft"},
		{"portal mismatch", "different-portal", "", "destination_changed"},
		{"missing find", "", `{"html":"<p>No placeholder</p>"}`, "placeholder_unsupported"},
		{"twice in string", "", `{"html":"<p>[HOOK] [HOOK]</p>"}`, "placeholder_unsupported"},
		{"two strings", "", `{"html":"<p>[HOOK]</p>","other":"[HOOK]"}`, "placeholder_unsupported"},
		{"non-html key", "", `{"text":"<p>[HOOK]</p>"}`, "placeholder_unsupported"},
		{"HTML attribute", "", `{"html":"<a href=\"[HOOK]\">link</a>"}`, "placeholder_unsupported"},
		{"script text", "", `{"html":"<script>[HOOK]</script>"}`, "placeholder_unsupported"},
		{"duplicate JSON key", "", `{"html":"[HOOK]","html":"different"}`, "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &hubFixture{t: t, at: time.Now(), mode: tc.mode, template: tc.content}
			h := f.handler(t.TempDir())
			h.read = func() (keychain.Secret, error) { return keychain.FromString(hubFixtureRead) }
			_, err := h.place(t.Context(), hubFixtureReq())
			if err != refusal(tc.code) {
				t.Fatalf("got %v want %s", err, tc.code)
			}
		})
	}
	d, err := approval.DecodeHubSpotDraft(hubFixtureReq().Params)
	noGoogleError(t, err)
	_, _, err = hubContentEdit([]byte(`{"subject":"[HOOK]","content":{"html":"<p>[HOOK]</p>"}}`), d, false)
	if err != refusal("placeholder_unsupported") {
		t.Fatal("did not search outside content")
	}
}

func TestHubSpotIntakeRefusesPlaceholderInNameOrSubject(t *testing.T) {
	for _, field := range []string{"name", "subject"} {
		t.Run(field, func(t *testing.T) {
			f := &hubFixture{t: t, at: time.Now()}
			h := f.handler(t.TempDir())
			h.read = func() (keychain.Secret, error) {
				t.Error("intake attempted to open the read slot")
				return keychain.Secret{}, errors.New("unexpected credential read")
			}
			req := hubFixtureReq()
			req.Params[field] = "Weekly [HOOK] draft"
			if _, err := h.place(t.Context(), req); err != refusal("placeholder_in_name_or_subject") {
				t.Fatalf("unexpected intake result: %v", err)
			}
		})
	}
}

func TestHubSpotVerifyChecksHTMLAndExactNameAndSubject(t *testing.T) {
	const proposal = "apr_01m6a6ft00e81840g2081040g3"
	const edited = `{"widgets":[{"html":"<p>Fresh text</p>"}],"notes":"[HOOK]"}`
	// Check read-back independently of intake so drafts already in the journal are covered.
	d := approval.HubSpotDraftParams{TemplateID: "42", Name: "Weekly [HOOK]", Subject: "Subject [HOOK]",
		Replacements: []approval.HubSpotReplacement{{Find: "[HOOK]", Text: "Fresh text"}}}
	for _, tc := range []struct {
		label, name, subject, content string
		want                          bool
	}{
		{"find outside HTML", d.CloneName(proposal), d.Subject, edited, true},
		{"find in HTML", d.CloneName(proposal), d.Subject, `{"widgets":[{"html":"<p>Fresh text [HOOK]</p>"}]}`, false},
		{"different name", d.CloneName(proposal) + " changed", d.Subject, edited, false},
		{"different subject", d.CloneName(proposal), d.Subject + " changed", edited, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			content := json.RawMessage(tc.content)
			f := &hubFixture{t: t, at: time.Now(), name: tc.name, subject: tc.subject, content: content, patches: 1}
			h := f.handler(t.TempDir())
			read, err := keychain.FromString(hubFixtureRead)
			noGoogleError(t, err)
			defer read.Clear()
			a := hubAPI{h: h, key: read}
			if got := a.verify(t.Context(), proposal, d, "84", hubContentHash(content)); got != tc.want {
				t.Fatalf("verify = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestHubSpotDisallowedRoutesNeverReachTransport(t *testing.T) {
	f := &hubFixture{t: t, at: time.Now()}
	h := f.handler(t.TempDir()) // any request reaching the fake under these cases fails
	s, err := keychain.FromString(hubFixtureWrite)
	noGoogleError(t, err)
	defer s.Clear()
	for _, tc := range []struct {
		method, path string
		q            url.Values
		body         any
		write        bool
	}{
		{"POST", hubEmails + "/84/publish", nil, true, true}, {"POST", hubEmails + "/84/unpublish", nil, true, true},
		{"POST", hubEmails + "/single-send", nil, true, true}, {"POST", "/marketing/transactional/2026-09/single-email/send", nil, true, true},
		{"DELETE", hubEmails + "/84", nil, nil, true}, {"POST", hubEmails, nil, true, true},
		{"PATCH", hubEmails + "/84/draft", nil, true, true}, {"POST", hubClone, nil, true, false}, {"PATCH", hubEmails + "/84", nil, true, false},
		{"GET", hubEmails + "/%38%34", nil, nil, false}, {"GET", hubEmails + "/84?archived=true", nil, nil, false},
		{"GET", hubEmails, url.Values{"limit": {"1"}, "unexpected": {"a"}}, nil, false},
		{"GET", "https://other.example.test" + hubEmails + "/84", nil, nil, true},
	} {
		a := hubAPI{h, s, nil, tc.write}
		if _, err := a.call(t.Context(), tc.method, tc.path, tc.q, tc.body, "fixture"); err != refusal("destination_changed") {
			t.Fatal("unlisted route was not refused")
		}
	}
}

func TestHubSpotSetupAndConfig(t *testing.T) {
	c := CheckProviderConfig([]byte(`{"hubspot":{"portal":123,"account":"owner@example.test"},"signal_record_actions":["hubspot.email.draft"]}`))
	if c.Status != "invalid" || len(c.Problems) != 1 || c.Problems[0].Code != "local_only" {
		t.Fatalf("unexpected config result: %v", c.Problems)
	}
	for _, value := range []string{"0", "31", "1.5", "null"} {
		if c := CheckProviderConfig([]byte(`{"hubspot_drafts_per_hour":` + value + `}`)); c.Status != "invalid" {
			t.Fatal("accepted out-of-bounds cap")
		}
	}
	for _, value := range []string{"1", "30"} {
		if c := CheckProviderConfig([]byte(`{"hubspot_drafts_per_hour":` + value + `}`)); c.Status != "ok" {
			t.Fatal("refused valid cap")
		}
	}
	if (Settings{}).HubSpotHourlyLimit() != 10 {
		t.Fatal("wrong default")
	}
	dir := t.TempDir()
	noGoogleError(t, os.Chmod(dir, 0o700))
	f := &hubFixture{t: t, at: time.Now()}
	j, err := approval.OpenJournal(dir, f.at, "")
	noGoogleError(t, err)
	defer j.Close()
	h := f.handler(dir)
	read, err := keychain.FromString(hubFixtureRead)
	noGoogleError(t, err)
	defer read.Clear()
	write, err := keychain.FromString(hubFixtureWrite)
	noGoogleError(t, err)
	defer write.Clear()
	key := bytes.Repeat([]byte{5}, 32)
	defer clear(key)
	f.mode = "different-portal"
	if _, err := h.saveSlot(t.Context(), hubReadSlot, read, key); err != refusal("destination_changed") {
		t.Fatal("setup accepted wrong account")
	}
	f.mode = ""
	_, err = h.saveSlot(t.Context(), hubReadSlot, read, key)
	noGoogleError(t, err)
	if _, err := h.saveSlot(t.Context(), hubWriteSlot, read, key); err != refusal("credential_reused") {
		t.Fatal("setup reused an unattended key")
	}
	_, err = h.saveSlot(t.Context(), hubWriteSlot, write, key)
	noGoogleError(t, err)
	if _, err := h.saveSlot(t.Context(), hubReadSlot, write, key); err != refusal("credential_reused") {
		t.Fatal("setup moved the sealed key into the unattended slot")
	}
	if f.lists != 2 || f.clones != 0 || f.patches != 0 {
		t.Fatal("setup was not read-only")
	}
	if _, err := h.write(bytes.Repeat([]byte{4}, 32)); err == nil {
		t.Fatal("write key opened with wrong vault key")
	}
	opened, err := h.write(key)
	noGoogleError(t, err)
	defer opened.Clear()
	if !opened.Same(write) {
		t.Fatal("wrong write key")
	}
}
