package egresstest

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/CrossTerra/beacon/internal/buildinfo"
)

type signalCall struct {
	Name, Method, Path   string
	Bearers, Query, Send []string
	QueryValues          map[string][]string `json:"query_values"`
	OptionalQuery        []string            `json:"optional_query"`
	RepeatedQuery        []string            `json:"repeated_query"`
	EventType            string              `json:"event_type"`
	ExcludedEventTypes   []string            `json:"excluded_event_types"`
	FixedMCPOnly         bool                `json:"fixed_mcp_only"`
	StartSession         []signalTool        `json:"start_session_tools"`
	GetRoutine           []signalTool        `json:"get_routine_tools"`
	GetSystemStatus      []signalTool        `json:"get_system_status_tools"`
}

type signalTool struct {
	Name      string
	Arguments map[string]any
}

type callInventory struct {
	Calls          []signalCall
	FixtureCalls   []signalCall `json:"fixture_calls"`
	RequestHeaders []string     `json:"request_headers"`
}

// Bearers maps exact synthetic token values to Beacon's wire roles. The
// recorder never infers a role from the route or prints a token on failure.
type Bearers map[string]string

func Bearer(role, token string) Bearers { return Bearers{token: role} }

const ApprovalAppToken = "fixture-approval-app"

func ApprovalApp(h http.Header) { h.Set("Authorization", "Bearer "+ApprovalAppToken) }

func fixtureBearers(t testing.TB, auth Bearers) Bearers {
	t.Helper()
	if len(auth) == 0 {
		t.Fatal("Signal fake must declare its synthetic bearers")
	}
	for token, role := range auth {
		if token == "" || role == "" {
			t.Fatal("Signal fake has an empty token or role")
		}
	}
	return maps.Clone(auth)
}

func signalInventory(t testing.TB) callInventory {
	t.Helper()
	inventory, err := loadSignalInventory()
	if err != nil {
		t.Fatal(err)
	}
	return inventory
}

func loadSignalInventory() (callInventory, error) {
	var inventory callInventory
	err := loadContract("signal-calls.json", &inventory)
	if err == nil && len(inventory.Calls) == 0 {
		err = errors.New("missing Signal call inventory")
	}
	return inventory, err
}

func loadContract(name string, dest any) error {
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	for {
		b, err := os.ReadFile(filepath.Join(dir, "contracts", name))
		if err == nil {
			if err := json.Unmarshal(b, dest); err != nil {
				return fmt.Errorf("decode contracts/%s: %w", name, err)
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) || dir == filepath.Dir(dir) {
			return fmt.Errorf("locate contracts/%s: %w", name, err)
		}
		dir = filepath.Dir(dir)
	}
}

// SignalChecker checks production-route requests in fixtures, including helper
// processes with no testing.TB. Only digests of registered tokens are retained.
type SignalChecker struct {
	inventory callInventory
	mu        sync.RWMutex
	roles     map[[sha256.Size]byte]string
}

func NewSignalChecker() (*SignalChecker, error) {
	inventory, err := loadSignalInventory()
	if err != nil {
		return nil, err
	}
	return &SignalChecker{inventory: inventory, roles: make(map[[sha256.Size]byte]string)}, nil
}

// Register pins a fixture token to one role, not a role inferred from its requests.
func (s *SignalChecker) Register(role, token string) error {
	if token == "" || !slices.ContainsFunc(s.inventory.Calls, func(call signalCall) bool { return slices.Contains(call.Bearers, role) }) {
		return errors.New("signal contract: invalid fixture bearer registration")
	}
	digest := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	if other := s.roles[digest]; other != "" && other != role {
		return errors.New("signal contract: fixture bearer used for two roles")
	}
	s.roles[digest] = role
	return nil
}

func (s *SignalChecker) Check(r *http.Request) error {
	return checkSignalRequestRole(r, s.inventory.Calls, func(token string) string {
		s.mu.RLock()
		defer s.mu.RUnlock()
		return s.roles[sha256.Sum256([]byte(token))]
	}, s.inventory.RequestHeaders...)
}

// retiredBearers stay in the inventory only because capability names are append-only within a
// contract format. Beacon no longer presents them (DEC-87), so their calls declare no egress.
var retiredBearers = []string{"reader"}

// SignalRoutes returns the routes Beacon's own calls use, without calls made only by a retired bearer.
func SignalRoutes(t testing.TB) map[string]bool {
	t.Helper()
	routes := map[string]bool{}
	for _, call := range signalInventory(t).Calls {
		if !slices.ContainsFunc(call.Bearers, func(b string) bool { return !slices.Contains(retiredBearers, b) }) {
			continue
		}
		routes[call.Method+" "+call.Path] = true
	}
	return routes
}

// SignalSessionTools returns the fixed calls made by start_session. Render
// the one reply-derived selector with the handle supplied by the fake.
func SignalSessionTools(t testing.TB, handle string) map[string]map[string]any {
	t.Helper()
	tools := map[string]map[string]any{}
	for _, call := range signalInventory(t).Calls {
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
func SignalHandler(t testing.TB, auth Bearers, next http.Handler, features ...string) http.Handler {
	t.Helper()
	inventory := signalInventory(t)
	calls := inventory.fixtureCalls(t, features)
	bearers := fixtureBearers(t, auth)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := checkSignalRequest(r, calls, bearers, inventory.RequestHeaders...); err != nil {
			t.Errorf("Signal fixture (features %v): %v", features, err)
		}
		next.ServeHTTP(w, r)
	})
}

func NewSignalServer(t testing.TB, auth Bearers, handler http.Handler, features ...string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(SignalHandler(t, auth, handler, features...))
}

func NewSignalTLSServer(t testing.TB, auth Bearers, handler http.Handler) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(SignalHandler(t, auth, handler))
}

// SignalTransport checks requests to a synthetic transport (without opening a connection).
func SignalTransport(t testing.TB, auth Bearers, next http.RoundTripper, features ...string) http.RoundTripper {
	t.Helper()
	inventory := signalInventory(t)
	return &signalTransport{t: t, next: next, calls: inventory.fixtureCalls(t, features), bearers: fixtureBearers(t, auth), features: features, requestHeaders: inventory.RequestHeaders}
}

// SignalTransportFunc checks an in-memory Signal fixture against the call inventory.
func SignalTransportFunc(t testing.TB, auth Bearers, next func(*http.Request) (*http.Response, error), features ...string) http.RoundTripper {
	t.Helper()
	return SignalTransport(t, auth, signalFixtureRoundTrip(next), features...)
}

type signalFixtureRoundTrip func(*http.Request) (*http.Response, error)

func (f signalFixtureRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// SignalFixtureProbeTransport checks calls made by the end-to-end harness itself,
// not by Beacon. The harness supplies a loopback-only transport.
func SignalFixtureProbeTransport(t testing.TB, auth Bearers, next http.RoundTripper) http.RoundTripper {
	t.Helper()
	return &signalTransport{t: t, next: next, calls: signalInventory(t).FixtureCalls, bearers: fixtureBearers(t, auth)}
}

type signalTransport struct {
	t              testing.TB
	next           http.RoundTripper
	calls          []signalCall
	bearers        Bearers
	features       []string
	requestHeaders []string
}

func (s *signalTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	if err := checkSignalRequest(r, s.calls, s.bearers, s.requestHeaders...); err != nil {
		s.t.Errorf("Signal fixture (features %v): %v", s.features, err)
	}
	return s.next.RoundTrip(r)
}

func checkSignalRequestHeaders(h http.Header, role string, required []string) error {
	want := map[string]buildinfo.Role{"collector": buildinfo.Collector, "collector_candidate": buildinfo.Collector,
		"approval_app": buildinfo.App, "assistant": buildinfo.Assistant, "pairing_code": buildinfo.Pairing}
	for _, name := range required {
		values := h.Values(name)
		if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
			return fmt.Errorf("signal contract: expected one nonempty %s header", name)
		}
		if strings.EqualFold(name, "User-Agent") {
			if client, ok := want[role]; !ok || values[0] != buildinfo.UserAgent(client) {
				return fmt.Errorf("signal contract: wrong build User-Agent for %s", role)
			}
		}
	}
	return nil
}

func checkSignalRequest(r *http.Request, calls []signalCall, bearers Bearers, requestHeaders ...string) error {
	return checkSignalRequestRole(r, calls, func(token string) string { return bearers[token] }, requestHeaders...)
}

func checkSignalRequestRole(r *http.Request, calls []signalCall, roleFor func(string) string, requestHeaders ...string) error {
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 {
		return errors.New("signal contract: expected one authorization header")
	}
	token, ok := strings.CutPrefix(headers[0], "Bearer ")
	role := roleFor(token)
	if !ok || role == "" {
		return errors.New("signal contract: unregistered fixture bearer")
	}
	if err := checkSignalRequestHeaders(r.Header, role, requestHeaders); err != nil {
		return err
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return errors.New("signal contract: invalid query encoding")
	}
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
			!slices.Contains(call.Bearers, role) || !call.matchQuery(query) {
			continue
		}
		if batch, ok := body.([]any); ok && call.Path == "/mcp" {
			if !call.FixedMCPOnly && len(batch) != 0 && !slices.ContainsFunc(batch, func(msg any) bool {
				return !signalObject(msg, call.Send) || fixedMCPID(msg) != ""
			}) {
				return nil
			}
		} else if body == nil && len(call.Send) == 0 || len(call.Send) != 0 && signalObject(body, call.Send) {
			if call.matchEventType(body) && (call.Path != "/mcp" || call.matchFixedMCPTool(body)) {
				return nil
			}
		}
	}
	return fmt.Errorf("signal contract: %s request has no matching route and declared fields", r.Method)
}

func (call signalCall) matchEventType(body any) bool {
	obj, _ := body.(map[string]any)
	typ, _ := obj["type"].(string)
	return (call.EventType == "" || call.EventType == typ) && !slices.Contains(call.ExcludedEventTypes, typ)
}

// In fixtures, the internal request ID distinguishes Beacon's fixed tool
// reads from ordinary forwarded assistant JSON-RPC. This is not a runtime gate.
func fixedMCPID(body any) string {
	msg, _ := body.(map[string]any)
	id, _ := msg["id"].(string)
	if strings.HasPrefix(id, "beacon-start-") {
		return id
	}
	return ""
}

func (call signalCall) matchFixedMCPTool(body any) bool {
	id := fixedMCPID(body)
	if id == "" {
		return !call.FixedMCPOnly
	}
	msg := body.(map[string]any)
	params, _ := msg["params"].(map[string]any)
	name, _ := params["name"].(string)
	args, _ := params["arguments"].(map[string]any)
	if msg["jsonrpc"] != "2.0" || msg["method"] != "tools/call" || len(params) != 2 || args == nil || id != "beacon-start-"+name {
		return false
	}
	for _, group := range [][]signalTool{call.StartSession, call.GetRoutine, call.GetSystemStatus} {
		for _, tool := range group {
			if tool.Name == name && tool.Arguments != nil && matchSignalToolArgs(args, tool.Arguments) {
				return true
			}
		}
	}
	return false
}

var (
	mcpFixtureHandle  = regexp.MustCompile(`^@[a-z0-9][a-z0-9_.-]{0,127}$`)
	mcpFixtureRoutine = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

func matchSignalToolArgs(args, declared map[string]any) bool {
	for key := range args {
		if _, ok := declared[key]; !ok {
			return false
		}
	}
	for key, want := range declared {
		got, present := args[key]
		if !present && want == "{visible_role_release_integer_if_present}" {
			continue
		}
		if !present || !matchSignalToolArg(got, want, args) {
			return false
		}
	}
	return true
}

func matchSignalToolArg(got, want any, args map[string]any) bool {
	switch want {
	case "{org_release_integer}", "{visible_role_release_integer_if_present}":
		n, ok := got.(float64)
		return ok && n >= 0 && n <= 1<<53-1 && n == math.Trunc(n)
	case "{name}":
		name, _ := got.(string)
		return mcpFixtureRoutine.MatchString(name)
	}
	if template, ok := want.(string); ok && strings.Contains(template, "@{handle}") {
		viewer, _ := args["viewer"].(string)
		return mcpFixtureHandle.MatchString(viewer) && got == strings.ReplaceAll(template, "@{handle}", viewer)
	}
	return reflect.DeepEqual(got, want)
}

func (call signalCall) matchQuery(query url.Values) bool {
	for key, values := range query {
		if !slices.Contains(call.Query, key) || len(values) != 1 && !slices.Contains(call.RepeatedQuery, key) {
			return false
		}
		for _, value := range values {
			allowed, fixed := call.QueryValues[key]
			if value == "" || fixed && !slices.Contains(allowed, value) {
				return false
			}
		}
	}
	for _, key := range call.Query {
		if !query.Has(key) && !slices.Contains(call.OptionalQuery, key) {
			return false
		}
	}
	return true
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
