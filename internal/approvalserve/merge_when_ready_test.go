package approvalserve

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
)

func deferredParams() approval.Object {
	return approval.Object{"repo": "Fixture/repo", "number": int64(1), "base": "main", "head": mergeHead, "method": "rebase", "when_ready": true}
}

func TestDeferredMergePasskeyAndProvider(t *testing.T) {
	for _, mode := range []string{"merged", "refused", "restart", "hostile gates", "hostile receipt", "final head moved"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			opts := options(t)
			seedFastVault(t, opts.StateDir)
			must(t, os.WriteFile(filepath.Join(opts.StateDir, "action-providers.json"), []byte(`{"github":{"origin":"https://github.fixture.test","user_id":123}}`), 0o600))
			key, prf := registerFixturePasskey(t, opts.StateDir)
			var puts atomic.Int32
			var active atomic.Bool
			base := new(gitProviderFixture).transport(t)
			opts.ProviderTransport = func([]string) http.RoundTripper {
				return transportFunc(func(r *http.Request) (*http.Response, error) {
					write := r.Header.Get("Authorization") == "Bearer "+mergeWrite
					head := mergeHead
					if mode == "final head moved" && write && active.Load() {
						head = mergeSHA
					}
					switch r.Method + " " + r.URL.Path {
					case "GET /repos/Fixture/repo/pulls/1":
						return fixtureTransportAnswer(200, `{"number":1,"state":"open","merged":false,"mergeable":true,"mergeable_state":"clean","base":{"ref":"main","sha":"`+mergeSHA+`","repo":{"id":456,"full_name":"Fixture/repo"}},"head":{"sha":"`+head+`"}}`)
					case "POST /graphql":
						if mode == "hostile gates" && active.Load() {
							return fixtureTransportAnswer(200, `{"errors":[{"message":"HOSTILE PROVIDER TEXT"}],"data":{}}`)
						}
						return fixtureTransportAnswer(200, `{"data":{"repository":{"id":"repo","nameWithOwner":"Fixture/repo","pullRequest":{"id":"pr","number":1,"headRefOid":"`+head+`","baseRefOid":"`+mergeSHA+`","baseRefName":"main","state":"OPEN","isDraft":false,"mergeable":"MERGEABLE","mergeStateStatus":"CLEAN","reviewDecision":null,"reviewThreads":{"totalCount":0,"nodes":[],"pageInfo":{"hasNextPage":false}}}}}}`)
					case "GET /repos/Fixture/repo/commits/" + mergeHead + "/check-runs":
						state := `"status":"completed","conclusion":"success"`
						if mode == "restart" && active.Load() {
							if write {
								t.Error("poll used the write token")
							}
							state = `"status":"in_progress","conclusion":null`
						}
						return fixtureTransportAnswer(200, `{"total_count":1,"check_runs":[{"id":1,"name":"Cursor Bugbot","head_sha":"`+mergeHead+`",`+state+`,"app":{"id":2,"slug":"cursor"}}]}`)
					case "GET /repos/Fixture/repo/commits/" + mergeHead + "/status":
						return fixtureTransportAnswer(200, `{"total_count":0,"statuses":[],"sha":"`+mergeHead+`"}`)
					case "PUT /repos/Fixture/repo/pulls/1/merge":
						puts.Add(1)
						var payload map[string]string
						if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || !write || len(payload) != 2 || payload["sha"] != mergeHead || payload["merge_method"] != "rebase" {
							t.Error("wrong merge authority or payload")
						}
						r.Body.Close()
						switch mode {
						case "refused":
							return fixtureTransportAnswer(405, `{"message":"HOSTILE PROVIDER TEXT"}`)
						case "hostile receipt":
							return fixtureTransportAnswer(200, `{"merged":false,"merged":true,"sha":"`+mergeSHA+`"}`)
						default:
							return fixtureTransportAnswer(200, `{"merged":true,"sha":"`+mergeSHA+`"}`)
						}
					default:
						return base.RoundTrip(r)
					}
				})
			}
			b, stop := launchBrowser(t, opts)
			_, page := b.request(http.MethodPost, "/settings/begin", url.Values{"csrf": {b.csrf}, "service": {"github"}}, 200)
			form := b.form(key, prf, page)
			form.Set("read_token", mergeRead)
			form.Set("write_token", mergeWrite)
			b.request(http.MethodPost, "/settings/save", form, 200)
			wire, err := actsocket.Call(t.Context(), opts.StateDir, approval.Object{"op": "propose", "type": "github.merge", "params": deferredParams(),
				"reason": "fixture", "agent": approval.Object{"name": "fixture"}}, 0)
			must(t, err)
			var p struct{ ID string }
			must(t, json.Unmarshal(wire, &p))
			if !approval.ValidID(p.ID, "apr") {
				t.Fatal("proposal refused", string(wire))
			}
			approve := func(b browser) {
				_, page := b.request(http.MethodPost, "/freeze", url.Values{"csrf": {b.csrf}, "id": {p.ID}}, 200)
				for _, want := range []string{mergeHead, "deadline", "bugbot_check_successful"} {
					if !strings.Contains(page, want) {
						t.Fatal("review missing", want)
					}
				}
				active.Store(true)
				b.request(http.MethodPost, "/approve", b.form(key, prf, page), 200)
			}
			approve(b)
			want := 0
			switch mode {
			case "merged":
				b.waitFor(p.ID, "github:merge:"+mergeSHA)
				want = 1
			case "refused":
				b.waitFor(p.ID, "not_mergeable")
				want = 1
			case "hostile receipt":
				b.waitFor(p.ID, "outcome_unknown")
				want = 1
			case "hostile gates":
				b.waitFor(p.ID, "pull_request_unavailable")
			case "final head moved":
				b.waitFor(p.ID, "head_moved")
			case "restart":
				b.waitFor(p.ID, "checks_pending")
				assertCredentialNotOnDisk(t, opts.StateDir)
				stop()
				active.Store(false) // ready now, but the new service has no write authority
				b, stop = launchBrowser(t, opts)
				b.waitFor(p.ID, "needs_reapproval")
				if puts.Load() != 0 {
					t.Fatal("restart merged without a fresh approval")
				}
				// Leave the provider ready after the fresh assertion in this branch.
				_, page := b.request(http.MethodPost, "/freeze", url.Values{"csrf": {b.csrf}, "id": {p.ID}}, 200)
				b.request(http.MethodPost, "/approve", b.form(key, prf, page), 200)
				b.waitFor(p.ID, "github:merge:"+mergeSHA)
				want = 1
			}
			stop()
			if got := int(puts.Load()); got != want {
				t.Fatalf("merge attempts = %d, want %d", got, want)
			}
			assertCredentialNotOnDisk(t, opts.StateDir)
		})
	}
}

func assertCredentialNotOnDisk(t *testing.T, dir string) {
	t.Helper()
	must(t, filepath.WalkDir(dir, func(path string, f fs.DirEntry, err error) error {
		if err != nil || !f.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(path)
		if err == nil && (bytes.Contains(b, []byte(mergeWrite)) || bytes.Contains(b, []byte("Zml4dHVyZS13cml0ZS1jcmVkZW50aWFs"))) {
			t.Error("write credential persisted in", filepath.Base(path))
		}
		return err
	}))
}
