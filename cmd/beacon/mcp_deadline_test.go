//go:build goexperiment.synctest

package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/egress/egresstest"
	"github.com/CrossTerra/beacon/internal/keychain"
)

func TestMCPPromptListingUsesNormalDeadline(t *testing.T) {
	synctest.Run(func() {
		var out, stderr bytes.Buffer
		key, err := keychain.FromString(mcpTestKey)
		must(t, err)
		defer key.Clear()
		f := mcpForwarder{ctx: context.Background(), endpoint: "https://signal.example.test/mcp", out: &out, err: &stderr, key: key,
			client: &http.Client{Timeout: mcpTimeout, Transport: egresstest.SignalTransport(t, egresstest.Bearer("assistant", mcpTestKey), signalCheckTransport(func(r *http.Request) (*http.Response, error) {
				deadline, ok := r.Context().Deadline()
				if !ok || time.Until(deadline) != mcpTimeout {
					t.Errorf("prompts/list deadline: got %s, want %s", time.Until(deadline), mcpTimeout)
				}
				select {
				case <-r.Context().Done():
					return nil, r.Context().Err()
				case <-time.After(sessionTimeout + time.Second):
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(
						`{"jsonrpc":"2.0","id":1,"result":{"prompts":[{"name":"signal_prompt"}]}}`))}, nil
				}
			}))}}
		request, ok := f.parse(mcpLine{body: []byte(`{"jsonrpc":"2.0","id":1,"method":"prompts/list"}`)})
		if !ok {
			t.Fatal("invalid fixture request")
		}
		f.forward(request)
		if line := out.String(); !strings.Contains(line, `"name":"signal_prompt"`) || !strings.Contains(line, `"name":"start_signal"`) {
			t.Fatalf("slow Signal prompt catalog was not merged: %s", line)
		}
	})
}
