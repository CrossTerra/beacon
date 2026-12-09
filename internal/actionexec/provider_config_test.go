package actionexec

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

func TestPublishedProviderSchemaAndExample(t *testing.T) {
	b, err := os.ReadFile("../../docs/schema/action-providers.schema.json")
	requireOK(t, err)
	if !bytes.Equal(b, ProviderSchema()) || !json.Valid(b) {
		t.Fatal("regenerate the published schema with beacon provider schema")
	}
	b, err = os.ReadFile("../../examples/action-providers.json")
	requireOK(t, err)
	c := CheckProviderConfig(b)
	if c.Status != "ok" || c.Adapters["github.workflow_dispatch"] != "staged" {
		t.Fatalf("example rejected: %+v", c.Problems)
	}
	p, err := New(c.Settings(), "", nil, nil)
	requireOK(t, err)
	if len(p.Handlers()) != 0 {
		t.Fatal("Enterprise setup or workflow settings added a live handler")
	}
}

func TestProviderValidationAggregatesAndIsolates(t *testing.T) {
	for _, tc := range []struct {
		file  string
		want  []string
		merge bool
	}{
		{`{"github":{"origin":"http://example.test","user_id":0},"google":{"calendar_scope":false},"window_starts_per_minute":2.5,"extra":null}`, []string{"/extra unknown_key", "/github/origin invalid_origin", "/github/user_id out_of_range", "/google/account required", "/google/calendar_scope wrong_type", "/window_starts_per_minute wrong_type"}, false},
		{`{"github":{"origin":"https://api.github.com","user_id":7,"workflow_dispatch":[{"repo":"orchard/stock","workflow":"refresh.yml","follow_minutes":721,"inputs":{"region":{"list":["ok","$bad"],"boolean":true}}}]},"slack":{"workspace":"T1","user_id":"U1"}}`, []string{"/github/workflow_dispatch/0/follow_minutes out_of_range", "/github/workflow_dispatch/0/inputs/region rule_count", "/github/workflow_dispatch/0/inputs/region/list/1 unsafe_value"}, true},
		{`{"github":null,"github":null}`, []string{" json_invalid"}, false},
		{`{"approval_notices":"\uD800"}`, []string{" json_invalid"}, false},
		{strings.Repeat(" ", MaxProviderConfig+1), []string{" file_too_large"}, false},
		{strings.Repeat(" ", MaxProviderConfig-2) + "{}", nil, false},
	} {
		c := CheckProviderConfig([]byte(tc.file))
		var problems []string
		for _, p := range c.Problems {
			problems = append(problems, p.Path+" "+p.Code)
		}
		if !slices.Equal(problems, tc.want) || (c.Settings().GitHub != nil) != tc.merge || tc.merge && (c.Settings().Slack == nil || len(c.Settings().GitHub.WorkflowDispatch) != 0) {
			t.Fatalf("got %v, wanted %v; bindings %+v", problems, tc.want, c.Adapters)
		}
	}
	for _, origin := range []string{"https://api.github.com", "https://api.region.ghe.com", "https://code.example.test/api/v3"} {
		if !validGitHubOrigin(origin, true) {
			t.Fatalf("refused %s", origin)
		}
	}
	for _, origin := range []string{"https://code.example.test/api/v3/", "https://code.example.test/api/v2", "https://code.example.test/api/v3?q=x", "https://foo..test", "https://foo.test:0443", "https://foo.test:99999"} {
		if validGitHubOrigin(origin, true) {
			t.Fatalf("accepted %s", origin)
		}
	}
}

func TestWorkflowInputRules(t *testing.T) {
	for _, tc := range []struct {
		rule          WorkflowInputRule
		allow, refuse string
	}{
		{WorkflowInputRule{OneOf: []string{"us", "eu"}}, "eu", "us,eu"},
		{WorkflowInputRule{List: []string{"api", "web"}}, "web,api", "api,api"},
		{WorkflowInputRule{Boolean: true}, "true", "True"},
		{WorkflowInputRule{Pattern: `^one|two$`}, "one", "one-other"},
	} {
		if !tc.rule.Allows(tc.allow) || tc.rule.Allows(tc.refuse) {
			t.Fatalf("incorrect rule verdict: %+v", tc.rule)
		}
		for _, value := range []string{"", "one other", "one\n", "one$", "one'", "`one`", "é", "web, api"} {
			if tc.rule.Allows(value) {
				t.Fatalf("unsafe value accepted: %q", value)
			}
		}
	}
}

func TestProviderCheckWithFakeGitHubEnterprise(t *testing.T) {
	for _, tc := range []struct {
		name, version string
		redirect      bool
	}{{"minimum", GitHubEnterpriseMinimum, false}, {"below", "3.16.9", false}, {"unknown", "", false}, {"redirect", GitHubEnterpriseMinimum, true}} {
		t.Run(tc.name, func(t *testing.T) {
			calls := make(chan string, 4)
			// Non-Signal fixture: Enterprise Server account and metadata responses.
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fixture-read-token" {
					t.Error("live check used the wrong method or credential")
				}
				calls <- r.URL.Path
				switch r.URL.Path {
				case "/api/v3/user":
					if tc.redirect {
						http.Redirect(w, r, "/decoy", http.StatusFound)
						return
					}
					_, _ = w.Write([]byte(`{"id":12,"type":"User","login":"fixture-user"}`))
				case "/api/v3/meta":
					_ = json.NewEncoder(w).Encode(map[string]string{"installed_version": tc.version})
				default:
					t.Error("unexpected outbound request")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			dir := filepath.Join(t.TempDir(), "state")
			j, err := approval.OpenJournal(dir, time.Now(), "")
			requireOK(t, err)
			defer j.Close()
			s := GitHubSettings{Origin: server.URL + "/api/v3", WebOrigin: server.URL, UserID: 12}
			b, err := s.binding()
			requireOK(t, err)
			token := secret("fixture-read-token")
			defer token.Clear()
			requireOK(t, keychain.StoreActionRead(dir, b, token))
			p, w := CheckLiveGitHub(t.Context(), dir, &s, func([]string) http.RoundTripper { return server.Client().Transport })
			if tc.redirect != (len(p) == 1) || (tc.version != GitHubEnterpriseMinimum) != (len(w) == 1 && w[0].Code == "host_version_untested") {
				t.Fatalf("unexpected result: problems %v warnings %v", p, w)
			}
			if len(calls) != 2 || <-calls != "/api/v3/user" || <-calls != "/api/v3/meta" {
				t.Fatal("live check contacted unexpected routes")
			}
		})
	}
}
