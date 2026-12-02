package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/cursor"
	"github.com/CrossTerra/beacon/internal/google"
	"github.com/CrossTerra/beacon/internal/google/googletest"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/source"
)

func setupPairedGoogleTest(t *testing.T, approvedEmail string, calendar bool) (*app, *strings.Builder, string, *googletest.Server, []string, func([]string), string) {
	t.Helper()
	dir, pair, signal := pairedPilot(t, "email:"+approvedEmail, "github:user:fixture")
	googleAPI := googletest.New(t)
	// The stock t1 fixture already has a reply; open state needs an unanswered conversation.
	googleAPI.Routes["/gmail/v1/users/me/threads/t1"] = func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, strings.Replace(googletest.ThreadT1, `"labelIds":["SENT"]`, `"labelIds":["DRAFT"]`, 1))
	}
	kinds := []string{"gmail"}
	if calendar {
		kinds = append(kinds, "calendar")
	}
	googleAPI.Scope = strings.Join(google.Scopes(kinds, false), " ")
	clientFile := filepath.Join(t.TempDir(), "client.json")
	must(t, os.WriteFile(clientFile, []byte(googletest.ClientFile), 0o600))
	a, _, _ := previewCLI()
	var transcript strings.Builder
	a.stdout, a.stderr = &transcript, &transcript
	a.euid = func() int { return 501 }
	a.now = func() time.Time { return time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC) }
	a.transport = pilotTransport(t, pair, signal.URL, "")
	a.google = googleEndpoints{tokenURL: googleAPI.URL + "/token", gmailBase: googleAPI.URL, apiBase: googleAPI.URL}
	a.google.open = func(consent string) error {
		u, err := url.Parse(consent)
		if err != nil {
			return err
		}
		q := u.Query()
		if q.Get("login_hint") != approvedEmail || q.Get("scope") != googleAPI.Scope {
			t.Error("wrong default account or requested grant")
		}
		googleAPI.Challenge = q.Get("code_challenge")
		callback := fmt.Sprintf("%s?code=%s&state=%s", q.Get("redirect_uri"), url.QueryEscape(googleAPI.Code), url.QueryEscape(q.Get("state")))
		resp, err := http.Get(callback)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Error("callback was refused")
		}
		return nil
	}
	a.stdin = strings.NewReader("y\n")
	args := []string{"source", "add", "google", "--client-file", clientFile, "--open"}
	if !calendar {
		args = append(args, "--gmail")
	}
	return a, &transcript, dir, googleAPI, args, func(p []string) { signal.Restrict(p...) }, signal.URL
}

func TestPairedGoogleCollector(t *testing.T) {
	a, out, _, googleAPI, args, restrict, signalURL := setupPairedGoogleTest(t, googletest.Email, true)
	restrict([]string{"gmail:*", "calendar:*"})
	// Observe the fake's POST without involving the fixture's normal Signal transport.
	var posted [][]byte
	transport := a.transport
	a.transport = func(hosts []string) http.RoundTripper {
		rt := transport(hosts)
		return grantTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodPost && r.URL.Host == "signal.fixture.test" && r.URL.Path == "/api/events" {
				copy, err := r.GetBody()
				if err != nil {
					return nil, err
				}
				var body bytes.Buffer
				_, err = body.ReadFrom(copy)
				copy.Close()
				if err != nil {
					return nil, err
				}
				posted = append(posted, body.Bytes())
			}
			return rt.RoundTrip(r)
		})
	}
	if code := a.main(t.Context(), args); code != 0 {
		t.Fatalf("source add: %s", out)
	}
	if len(posted) != 0 || !strings.Contains(out.String(), "starter-gmail-colleague") || !strings.Contains(out.String(), "Send these to Signal? [y/N]") {
		t.Fatal("expected an in-memory preview of the selected sources")
	}
	for _, secret := range []string{googletest.ClientSecret, googletest.Refresh, googletest.Access, googleAPI.Code} {
		if strings.Contains(out.String(), secret) {
			t.Fatal("a fixture credential was printed")
		}
	}
	var sanitized []string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Contains(line, "accounts.google.com") {
			line = "  [Google consent URL]"
		} else if strings.HasPrefix(line, "Waiting for the redirect to ") {
			line = "Waiting for the redirect to [loopback]"
		}
		sanitized = append(sanitized, line)
	}
	t.Logf("Google transcript:\n%s", strings.Join(sanitized, "\n"))
	cfg, err := a.loadConfig("")
	must(t, err)
	st, err := cursor.Read(cfg.StatePath())
	must(t, err)
	if !st.Accepted("gmail") || !st.Accepted("calendar") || cfg.Person.Identities["gmail"] != "email:"+googletest.Email {
		t.Fatal("not accepted by source")
	}
	out.Reset()
	if a.main(t.Context(), []string{"rules", "check"}) != 0 || !strings.Contains(out.String(), "4 rules, 0 warnings, no errors") {
		t.Fatalf("rules check: %s", out)
	}
	if a.main(t.Context(), []string{"run", "--once", "--summary"}) != 0 {
		t.Fatalf("send: %s (%s)", out, signalURL)
	}
	found := false
	for _, b := range posted {
		var event struct {
			Type       string
			To         []string
			By, Sealed json.RawMessage
		}
		must(t, json.Unmarshal(b, &event))
		if event.Type != "gmail.received" {
			continue
		}
		found = true
		if !reflect.DeepEqual(event.To, []string{"@fixture"}) || event.By != nil || !bytes.Contains(event.Sealed, []byte(`"subject"`)) ||
			!bytes.Contains(event.Sealed, []byte(`"owner+agents"`)) || bytes.Contains(b, []byte(`"body"`)) {
			t.Fatalf("bad sealed ask: %s", b)
		}
	}
	if !found {
		t.Fatal("no Gmail ask sent")
	}
	for _, req := range googleAPI.Requests() {
		if req.URL.Query().Get("format") == "full" {
			t.Fatal("Gmail body requested by paired collector")
		}
	}
}

func TestPairedGoogleRefusalsWriteNothing(t *testing.T) {
	for _, tc := range []struct{ name, email, want string }{
		{"unrestricted", googletest.Email, "signal admin restrict 'gmail:*'"},
		{"different profile", "someone@example.com", "the provider verified a different account"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, out, dir, _, args, _, _ := setupPairedGoogleTest(t, tc.email, false)
			before := fixtureTree(t, dir)
			if a.main(t.Context(), args) == 0 || !strings.Contains(out.String(), tc.want) || !reflect.DeepEqual(before, fixtureTree(t, dir)) {
				t.Fatalf("unexpected refusal or write: %s", out)
			}
		})
	}
}

func TestPairedGoogleRefusesPublicDomainBeforeOAuth(t *testing.T) {
	a, out, dir, googleAPI, args, _, _ := setupPairedGoogleTest(t, "fixture@gmail.com", false)
	before := fixtureTree(t, dir)
	if a.main(t.Context(), args) == 0 || !strings.Contains(out.String(), "the Gmail colleague rule cannot use a public email domain") ||
		len(googleAPI.Requests()) != 0 || !reflect.DeepEqual(before, fixtureTree(t, dir)) {
		t.Fatal("public-domain enrollment was not refused before OAuth")
	}
	for _, domain := range []string{"gmail.com", "OUTLOOK.com", "hotmail.com", "yahoo.co.uk", "icloud.com", "proton.me", "protonmail.com", "fastmail.fm"} {
		if !publicMailDomain("fixture@" + domain) {
			t.Errorf("allowed public domain %q", domain)
		}
	}
	if publicMailDomain("fixture@office.example.com") {
		t.Fatal("blocked a company domain")
	}
}

func TestPairedGmailStarterNearMisses(t *testing.T) {
	file, err := rules.Parse(pairedGoogleStarter("person@example.com", true))
	must(t, err)
	for _, tc := range []struct{ from, bulk string }{{"a@example.com", "true"}, {"a@other.com", "false"}, {"a@exampleXcom", "false"}} {
		it := source.Item{Source: "gmail", Type: "received", Addressed: true, Fields: map[string]string{"from": tc.from, "bulk": tc.bulk}}
		if file.Decide(it).Tier != rules.Never {
			t.Fatalf("Gmail near miss matched: %+v", tc)
		}
	}
	it := source.Item{Source: "gmail", Type: "sent", Fields: map[string]string{"to": "a@outside.com, b@exampleXcom"}}
	if file.Decide(it).Tier != rules.Never {
		t.Fatal("Gmail reply regular expression did not escape the domain")
	}
}

func TestPairedStarterPreservesExistingRules(t *testing.T) {
	a, _, _ := previewCLI()
	gh := []byte(pairedGitHubRules)
	g := pairedGoogleStarter("person@example.com", true)
	for _, tc := range []struct{ old, new []byte }{{gh, g}, {g, gh}} {
		merged := a.pairedRules(tc.old, tc.new, tc.old)
		file, err := rules.Parse(merged)
		must(t, err)
		if !bytes.HasPrefix(merged, tc.old) || len(file.Rules) != 9 {
			t.Fatal("existing starter entries changed or defaults missing")
		}
	}
	custom := append([]byte("# my rules\n"), gh...)
	if !bytes.Equal(a.pairedRules(custom, g, gh), custom) {
		t.Fatal("custom rules changed")
	}
}
