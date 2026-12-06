package egresstest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type signalCall struct {
	Method, Path         string
	Bearers, Query, Send []string
	StartSession         []struct {
		Name      string
		Arguments map[string]any
	} `json:"start_session_tools"`
}

func signalInventory(t testing.TB) []signalCall {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		b, err := os.ReadFile(filepath.Join(dir, "contracts", "signal-calls.json"))
		if err == nil {
			var inventory struct{ Calls []signalCall }
			if err := json.Unmarshal(b, &inventory); err != nil || len(inventory.Calls) == 0 {
				t.Fatal("missing or invalid Signal call inventory", err)
			}
			return inventory.Calls
		}
		if !errors.Is(err, os.ErrNotExist) || dir == filepath.Dir(dir) {
			t.Fatal("locate contracts/signal-calls.json:", err)
		}
		dir = filepath.Dir(dir)
	}
}

func SignalRoutes(t testing.TB) map[string]bool {
	t.Helper()
	routes := map[string]bool{}
	for _, call := range signalInventory(t) {
		routes[call.Method+" "+call.Path] = true
	}
	return routes
}

// SignalSessionTools returns the fixed calls made by start_session. Render
// the one reply-derived selector with the handle supplied by the fake.
func SignalSessionTools(t testing.TB, handle string) map[string]map[string]any {
	t.Helper()
	tools := map[string]map[string]any{}
	for _, call := range signalInventory(t) {
		for _, tool := range call.StartSession {
			if _, dup := tools[tool.Name]; dup || call.Path != "/mcp" || tool.Name == "" || tool.Arguments == nil {
				t.Fatal("invalid start_session inventory")
			}
			for key, value := range tool.Arguments {
				if text, ok := value.(string); ok {
					tool.Arguments[key] = strings.ReplaceAll(text, "{handle}", handle)
				}
			}
			tools[tool.Name] = tool.Arguments
		}
	}
	return tools
}

// SignalHandler puts the same inventory check as Recorder on a Signal fake
// whose client owns its transport. Only fixture metadata (not headers, body
// values or URLs with selectors) can appear in a failure.
func SignalHandler(t testing.TB, next http.Handler, bearers ...string) http.Handler {
	t.Helper()
	calls := signalInventory(t)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := checkSignalRequest(r, calls, bearers); err != nil {
			t.Error(err)
		}
		next.ServeHTTP(w, r)
	})
}

func NewSignalServer(t testing.TB, handler http.Handler, bearers ...string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(SignalHandler(t, handler, bearers...))
}

// SignalTransport checks requests to a synthetic transport (without opening a connection).
func SignalTransport(t testing.TB, next http.RoundTripper, bearers ...string) http.RoundTripper {
	t.Helper()
	return &signalTransport{t, next, signalInventory(t), bearers}
}

type signalTransport struct {
	t       testing.TB
	next    http.RoundTripper
	calls   []signalCall
	bearers []string
}

func (s *signalTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	if err := checkSignalRequest(r, s.calls, s.bearers); err != nil {
		s.t.Error(err)
	}
	return s.next.RoundTrip(r)
}

func checkSignalRequest(r *http.Request, calls []signalCall, bearers []string) error {
	var body any
	if r.Body != nil && r.Body != http.NoBody {
		b, err := io.ReadAll(r.Body)
		r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(b))
		if err != nil || len(b) != 0 && json.Unmarshal(b, &body) != nil {
			return errors.New("signal contract: unreadable request body")
		}
		if len(b) != 0 && body == nil {
			return errors.New("signal contract: null request body")
		}
	}
	for _, call := range calls {
		if r.Method != call.Method || !matchSignalPath(r.URL.Path, call.Path) ||
			len(bearers) != 0 && !slices.ContainsFunc(bearers, func(b string) bool { return slices.Contains(call.Bearers, b) }) {
			continue
		}
		fits := true
		for key := range r.URL.Query() {
			fits = fits && slices.Contains(call.Query, key)
		}
		if !fits {
			continue
		}
		if batch, ok := body.([]any); ok && call.Path == "/mcp" {
			if len(batch) != 0 && !slices.ContainsFunc(batch, func(msg any) bool { return !signalObject(msg, call.Send) }) {
				return nil
			}
		} else if body == nil && len(call.Send) == 0 || len(call.Send) != 0 && signalObject(body, call.Send) {
			return nil
		}
	}
	return fmt.Errorf("signal contract: %s request has no matching route and declared fields", r.Method)
}

func matchSignalPath(actual, template string) bool {
	left, right, param := strings.Cut(template, "{id}")
	if !param {
		return actual == template
	}
	middle, ok := strings.CutPrefix(actual, left)
	part, suffix := strings.CutSuffix(middle, right)
	return ok && suffix && part != "" && !strings.Contains(part, "/")
}

func signalObject(value any, allowed []string) bool {
	o, ok := value.(map[string]any)
	if !ok {
		return false
	}
	for key, v := range o {
		if strings.ContainsAny(key, ".[]*") || !signalField(key, v, allowed) {
			return false
		}
	}
	return true
}

func signalField(path string, value any, allowed []string) bool {
	if slices.Contains(allowed, path) {
		return true
	}
	switch v := value.(type) {
	case map[string]any:
		if slices.Contains(allowed, path+".*") {
			return true
		}
		if !slices.ContainsFunc(allowed, func(p string) bool { return strings.HasPrefix(p, path+".") }) {
			return false
		}
		for k, child := range v {
			if strings.ContainsAny(k, ".[]*") || !signalField(path+"."+k, child, allowed) {
				return false
			}
		}
		return true
	case []any:
		return slices.ContainsFunc(allowed, func(p string) bool { return p == path+"[]" || strings.HasPrefix(p, path+"[].") }) &&
			!slices.ContainsFunc(v, func(child any) bool { return !signalField(path+"[]", child, allowed) })
	case nil:
		return slices.ContainsFunc(allowed, func(p string) bool { return strings.HasPrefix(p, path+".") })
	default:
		return false
	}
}
