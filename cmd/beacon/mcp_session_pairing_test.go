package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/approvalserve"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/localstate"
)

func TestMCPStartSessionAfterOfflinePairing(t *testing.T) {
	for _, tc := range []struct {
		name   string
		legacy bool
	}{{"existing collector", true}, {"new install", false}} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := setupSignalApplyHome(t, seedCLIFixtureVault, "localhost", previewTemp(t))
			pair := signalPairingFixture(t, tc.legacy, false)
			signal := egresstest.NewSignalServer(t, pair.signalBearers(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.RequestURI() {
				case "/api/questions", fixturePlaybookQueue:
					if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+pair.keys[0] {
						t.Error("wrong owner inbox request")
						w.WriteHeader(401)
						return
					}
					fmt.Fprintf(w, `{"person":{"id":%q},"questions":[],"playbook_asks":[],"playbook_fyis":[],"playbook_drafts":[]}`, checkPerson)
				case "/mcp":
					var call struct {
						ID     any
						Params struct{ Name string }
					}
					if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+pair.keys[2] || json.NewDecoder(r.Body).Decode(&call) != nil {
						t.Error("wrong MCP request")
						w.WriteHeader(401)
						return
					}
					sessionWriteReply(w, call.ID, sessionFixtureReply(call.Params.Name), false)
				default:
					pair.serveHTTP(w, r)
				}
			}))
			t.Cleanup(signal.Close)
			pair.origin = signal.URL
			if tc.legacy {
				seedLegacyPairingCollectorAt(t, dir, signal.URL)
			}
			args := []string{"setup", "--pair", "--state-dir", dir, "--signal-origin", signal.URL}
			if code, text := pair.run(args, signal.URL, "yes\n"); code != 0 {
				t.Fatal("fixture pairing failed:", text)
			}
			origin, err := localstate.Load(dir)
			must(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				done <- approvalserve.Run(ctx, approvalserve.Options{StateDir: dir, Origin: origin, CheckOrigin: true,
					ListenReview: func() ([]net.Listener, error) { return nil, nil }})
			}()
			t.Cleanup(func() { cancel(); must(t, <-done) })

			wait, stop := context.WithTimeout(t.Context(), 10*time.Second)
			defer stop()
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for {
				if inbox := callMCPPlaybook(wait, dir, mcpReleaseFYIs, nil); inbox["count"] == 0 {
					break
				}
				select {
				case <-tick.C:
				case <-wait.Done():
					t.Fatal("fixture owner inbox did not become ready")
				}
			}
			c := startMCPTest(t, t.Context(), dir)
			for _, tool := range []string{mcpReleaseFYIs, mcpPlaybookAsks} {
				c.send(t, mcpRulesRequest(t, tool, approval.Object{}))
				inbox, _ := sessionToolReply(t, c)
				if fmt.Sprint(inbox["count"]) != "0" || !reflect.DeepEqual(inbox["items"], []any{}) {
					t.Fatalf("%s did not read the empty inbox: %v", tool, inbox)
				}
			}
			c.send(t, sessionCall)
			out, _ := sessionToolReply(t, c)
			assertSessionProvenance(t, out["playbook"].(approval.Object), "signal", fixtureOrgManifest)
			if fyis := out["now"].(approval.Object)["playbook_fyis"]; !reflect.DeepEqual(fyis, approval.Object{"items": []any{}}) {
				t.Fatalf("start_session did not read the same empty inbox: %v", fyis)
			}
			for _, binding := range []playbookBinding{{signal.URL + "/", checkPerson, pairingActor}, {signal.URL, checkApp, pairingActor}} {
				got := sessionReleaseFYIs(t.Context(), playbookReader{dir: dir, binding: binding})
				if !reflect.DeepEqual(got, nowUnavailable("binding_mismatch")) {
					t.Fatalf("service accepted or misclassified a different pin: %v", got)
				}
			}
			health := out["now"].(approval.Object)["beacon"].(approval.Object)
			if health["service_running"] != true || health["origin"] != signal.URL || health["handle"] != "@fixture" {
				t.Fatalf("start_session did not report startup pairing evidence: %v", health)
			}
			c.finish(t)
		})
	}
}
