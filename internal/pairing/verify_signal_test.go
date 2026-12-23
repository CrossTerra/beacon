package pairing

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/keychain"
)

const (
	relayPerson = "act_01m6a6ft00e40r2082080g2081"
	relayActor  = "act_01m6a6ft00e40r2082080g2082"
	relayTag    = "01m6a6ft00e40r2081040g2085"
	relayKeyID  = "key_" + relayTag
	relayPrefix = "email:person@example.test"
)

var relayKey = "sig_" + relayTag + "_" + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("R", 32)))

// The paired collector's key check, which runs at every start, passes whether or not Signal's actor replies carry
// approval_app (DEC-130), and refuses a collector that says it is the approval app.
func TestCollectorRelayWithoutApprovalAppField(t *testing.T) {
	for _, tc := range []struct {
		name string
		flag any // nil: the field is absent
		ok   bool
	}{
		{"absent", nil, true},
		{"false", false, true},
		{"true", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actor := map[string]any{"id": relayActor, "type": "integration", "works_for": relayPerson}
			if tc.flag != nil {
				actor["approval_app"] = tc.flag
			}
			s := egresstest.NewSignalServer(t, egresstest.Bearer("collector", relayKey), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body any
				switch r.URL.RequestURI() {
				case verifyMePath:
					body = map[string]any{"actor": actor, "scopes": []string{"read", "write", "relay"}, "curator": false, "key": map[string]any{"id": relayKeyID}}
				case verifyKeysPath:
					body = map[string]any{"data": []any{map[string]any{"id": relayKeyID, "actor_id": relayActor, "scopes": []string{"relay", "read", "write"},
						"identity_prefixes": []string{relayPrefix}, "revoked_at": nil, "signed_in": false}}, "next_cursor": nil}
				default:
					t.Errorf("unexpected request %s", r.URL)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				if err := json.NewEncoder(w).Encode(body); err != nil {
					t.Error(err)
				}
			}))
			defer s.Close()
			key, err := keychain.FromString(relayKey)
			if err != nil {
				t.Fatal(err)
			}
			grant, err := CollectorRelay(t.Context(), SignalCheckTarget{Origin: s.URL, PersonID: relayPerson, CollectorActor: relayActor}, key,
				func([]string) http.RoundTripper { return http.DefaultTransport })
			if ok := err == nil && slices.Equal(grant, []string{relayPrefix}); ok != tc.ok {
				t.Fatalf("CollectorRelay = %v, %v; want ok=%v", grant, err, tc.ok)
			}
		})
	}
}
