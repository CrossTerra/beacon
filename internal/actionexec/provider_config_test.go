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
		{`{"window_preflight_retry_seconds":14}`, []string{"/window_preflight_retry_seconds out_of_range"}, false},
		{`{"window_preflight_retry_seconds":null}`, []string{"/window_preflight_retry_seconds wrong_type"}, false},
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
		{WorkflowInputRule{Pattern: `^one|one-two$`}, "one-two", "one-two-three"},
		{WorkflowInputRule{Pattern: `^one|two$`}, "two", "prefix-two"},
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

func TestProviderProblemCodesAndPointers(t *testing.T) {
	const prefix = `{"github":{"origin":"https://api.github.com","user_id":7,"workflow_dispatch":[`
	const item = `{"repo":"orchard/stock","workflow":"refresh.yml"`
	const suffix = `]}}`
	branches, err := json.Marshal([]string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"})
	requireOK(t, err)
	for _, tc := range []struct{ name, entries, path, code string }{
		{"duplicate entry", item + `},` + strings.Replace(item, "orchard/stock", "ORCHARD/stock", 1) + `}`, "/1", "duplicate"},
		{"duplicate branch", item + `,"branches":["main","main"]}`, "/0/branches/1", "duplicate"},
		{"same slot", item + `,"read_slot":"custom","write_slot":"custom"}`, "/0/write_slot", "slot_shared"},
		{"reserved slot kind", item + `,"write_slot":"github-read"}`, "/0/write_slot", "slot_kind_conflict"},
		{"cross-entry slot kind", item + `,"write_slot":"custom"},` + strings.Replace(item, "refresh.yml", "test.yml", 1) + `,"read_slot":"custom"}`, "/1/read_slot", "slot_kind_conflict"},
		{"invalid pattern", item + `,"inputs":{"region":{"pattern":"^[$"}}}`, "/0/inputs/region/pattern", "invalid_pattern"},
		{"unbalanced pattern", item + `,"inputs":{"region":{"pattern":"^one)(?:two$"}}}`, "/0/inputs/region/pattern", "invalid_pattern"},
		{"false selector", item + `,"inputs":{"verbose":{"boolean":false}}}`, "/0/inputs/verbose/boolean", "invalid_value"},
		{"too many branches", item + `,"branches":` + string(branches) + `}`, "/0/branches", "too_many"},
		{"ref-like input", item + `,"inputs":{"targetSha":{"boolean":true}}}`, "/0/inputs/targetSha", "invalid_name"},
		{"object ID branch", item + `,"branches":["` + strings.Repeat("a", 40) + `"]}`, "/0/branches/0", "invalid_name"},
		{"fully qualified branch", item + `,"branches":["refs/heads/main"]}`, "/0/branches/0", "invalid_name"},
		{"warning outside enumeration", item + `,"inputs":{"region":{"one_of":["eu"],"warn":["eu","ap"]}}}`, "/0/inputs/region/warn/1", "invalid_value"},
		{"warning outside list", item + `,"inputs":{"region":{"list":["eu","ap"],"warn":["eu,eu"]}}}`, "/0/inputs/region/warn/0", "invalid_value"},
		{"warning outside boolean", item + `,"inputs":{"verbose":{"boolean":true,"warn":["maybe"]}}}`, "/0/inputs/verbose/warn/0", "invalid_value"},
		{"warning outside pattern", item + `,"inputs":{"region":{"pattern":"^eu$","warn":["ap"]}}}`, "/0/inputs/region/warn/0", "invalid_value"},
		{"warning matches pattern prefix only", item + `,"inputs":{"region":{"pattern":"^eu|ap$","warn":["eu-extra"]}}}`, "/0/inputs/region/warn/0", "invalid_value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := CheckProviderConfig([]byte(prefix + tc.entries + suffix))
			if c.Status != "invalid" || c.invalid || c.Settings().GitHub == nil || len(c.Settings().GitHub.WorkflowDispatch) != 0 ||
				!slices.ContainsFunc(c.Problems, func(p ConfigProblem) bool { return p.Code == tc.code && p.Path == workflowPath+tc.path }) {
				t.Fatalf("expected %s at %s%s; got %+v", tc.code, workflowPath, tc.path, c.Problems)
			}
		})
	}
	t.Run("unreadable file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "not-a-settings-file")
		requireOK(t, os.Mkdir(path, 0o700))
		c := ReadProviderConfig(path)
		if len(c.Problems) != 1 || c.Problems[0].Code != "file_unreadable" || c.Problems[0].Path != "" || !c.invalid {
			t.Fatalf("expected a file-level read problem, got %+v", c.Problems)
		}
	})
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
