package hubspot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/limited"
	"github.com/CrossTerra/beacon/internal/source"
)

const (
	Origin           = "https://api.hubapi.com"
	Address          = "api.hubapi.com:443"
	version          = "2026-09"
	objects          = "/crm/objects/" + version + "/"
	owners           = "/crm/owners/" + version
	pipes            = "/crm/pipelines/" + version + "/"
	assoc            = "/crm/associations/" + version + "/notes/"
	details          = "/account-info/" + version + "/details"
	properties       = "/crm/properties/" + version + "/"
	emails           = "/marketing/emails/" + version
	emailListRoute   = emails + "?limit={limit}&updatedAfter={date-time}&after={after}&includeStats={boolean}&archived={boolean}"
	emailDetailRoute = emails + "/{id}?includeStats=true"
)

var numericID = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)

var objectKinds = []string{"deals", "tickets", "tasks", "contacts", "companies", "notes"}
var associationKinds = []string{"deals", "tickets", "companies", "contacts"}

type route struct{ method, path string }

// Keep inventory and exact route checks together. The two owner routes carry additional runtime checks.
var routes = func() []route {
	r := []route{{"GET", details}, {"GET", owners + "/{ownerId}"}, {"GET", owners + "?email={account}"},
		{"GET", pipes + "deals"}, {"GET", pipes + "tickets"}}
	for _, kind := range objectKinds {
		r = append(r, route{"POST", objects + kind + "/search"})
		if kind != "notes" {
			r = append(r, route{"POST", objects + kind + "/batch/read"})
		}
	}
	for _, kind := range associationKinds {
		r = append(r, route{"POST", assoc + kind + "/batch/read"})
	}
	return r
}()

func (s *Source) EgressRoutes() []string {
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		out = append(out, r.method+" "+r.path)
	}
	for _, prop := range s.properties {
		out = append(out, "GET "+properties+prop.Object+"/"+prop.Name)
	}
	if slices.Contains(s.kinds, "marketing_emails") {
		out = append(out, "GET "+emailListRoute, "GET "+emailDetailRoute)
	}
	return out
}

func (p *pass) allow(method, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" || strings.Contains(raw, "#") {
		return &source.ScopeError{Family: "url"}
	}
	if u.Scheme != "https" || egress.Address(u) != Address || !(strings.EqualFold(u.Host, "api.hubapi.com") || strings.EqualFold(u.Host, Address)) {
		return &source.ScopeError{Family: "origin"}
	}
	if u.EscapedPath() != u.Path {
		return &source.ScopeError{Family: "path"}
	}
	if method == http.MethodGet && u.Path == owners {
		q, err := url.ParseQuery(u.RawQuery)
		if p.setup && err == nil && len(q) == 1 && len(q["email"]) == 1 && p.s.account != "" && q.Get("email") == p.s.account {
			return nil
		}
		return &source.ScopeError{Family: "owners/query"}
	}
	if method == http.MethodGet && slices.Contains(p.s.kinds, "marketing_emails") {
		if u.Path == emails {
			if validEmailListQuery(u.RawQuery) {
				return nil
			}
			return &source.ScopeError{Family: "marketing_emails/query"}
		}
		if id, ok := strings.CutPrefix(u.Path, emails+"/"); ok && numericID.MatchString(id) && p.checkpointDue[id] && u.RawQuery == "includeStats=true" {
			return nil
		}
	}
	if u.RawQuery != "" || u.ForceQuery {
		return &source.ScopeError{Family: "query"}
	}
	if method == http.MethodGet && strings.HasPrefix(u.Path, owners+"/") && numericID.MatchString(strings.TrimPrefix(u.Path, owners+"/")) {
		return nil
	}
	if method == http.MethodGet && strings.HasPrefix(u.Path, properties) {
		for _, prop := range p.s.properties {
			if u.Path == properties+prop.Object+"/"+prop.Name {
				return nil
			}
		}
	}
	for _, r := range routes {
		if r.method == method && r.path == u.Path && !strings.Contains(r.path, "{") {
			return nil
		}
	}
	return &source.ScopeError{Family: "route"}
}

// HubSpot returns an opaque token, not a URL to follow. Pass only a bounded, URL-encoded token back.
var emailAfter = regexp.MustCompile(`^[A-Za-z0-9_.~+/=-]{1,512}$`)

func validEmailListQuery(raw string) bool {
	q, err := url.ParseQuery(raw)
	if err != nil || q.Get("limit") == "" || q.Get("updatedAfter") == "" {
		return false
	}
	for k, values := range q {
		if len(values) != 1 {
			return false
		}
		v := values[0]
		switch k {
		case "limit":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > emailPageSize || strconv.Itoa(n) != v {
				return false
			}
		case "updatedAfter":
			if t, err := time.Parse(time.RFC3339Nano, v); err != nil || t.IsZero() {
				return false
			}
		case "includeStats", "archived":
			if v != "true" && v != "false" {
				return false
			}
		case "after":
			if !emailAfter.MatchString(v) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// Pacer shares one portal's search and total request budgets and daily pause across source loops.
// A zero Pacer is ready to use. No credential or response content is kept here.
type Pacer struct {
	mu                   sync.Mutex
	nextCall, nextSearch time.Time
	dailyUntil           time.Time
	zone                 *time.Location
}

func (p *Pacer) admit(ctx context.Context, search bool, c *limited.Client) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		p.mu.Lock()
		now := c.Now()
		if now.Before(p.dailyUntil) {
			p.mu.Unlock()
			return rateLimit("DAILY")
		}
		at := p.nextCall
		if search && p.nextSearch.After(at) {
			at = p.nextSearch
		}
		if !now.Before(at) {
			p.nextCall = now.Add(125 * time.Millisecond) // at most 80 per ten seconds
			if search {
				p.nextSearch = now.Add(250 * time.Millisecond)
			}
			p.mu.Unlock()
			return nil
		}
		p.mu.Unlock()
		if err := c.Pause(ctx, at.Sub(now)); err != nil {
			return err
		}
	}
}

func (p *Pacer) setZone(loc *time.Location) {
	p.mu.Lock()
	p.zone = loc
	p.mu.Unlock()
}

func (p *Pacer) daily(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	until := now.Add(time.Hour)
	if p.zone != nil {
		t := now.In(p.zone)
		until = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, p.zone)
	}
	if until.After(p.dailyUntil) {
		p.dailyUntil = until
	}
}

func rateLimit(policy string) error {
	return &source.RateLimitError{RateLimit: source.RateLimit{Status: http.StatusTooManyRequests, Reason: policy, RetryAfter: -1}}
}

var (
	errBadReply     = errors.New("hubspot: invalid API response")
	errRequest      = errors.New("hubspot: API request failed")
	errMissing      = errors.New("hubspot: not found")
	errPropertyType = errors.New("hubspot: tracked properties must be enumeration, date or datetime")
)

// Scope lists are never copied out of provider error text. Only exact known read scopes can be reported.
var readScopes = []string{
	"crm.objects.deals.read", "crm.objects.tickets.read", "crm.objects.contacts.read",
	"crm.objects.companies.read", "crm.objects.owners.read", "crm.objects.tasks.read", "crm.objects.notes.read",
	"crm.schemas.contacts.read", "crm.schemas.companies.read", emailScope,
}

type scopeFailure struct{ names []string }

func (e *scopeFailure) Error() string {
	if len(e.names) == 0 {
		return "hubspot: missing required scopes; check the service key's CRM read scopes"
	}
	return "hubspot: missing required scopes: " + strings.Join(e.names, ", ")
}
func (e *scopeFailure) Unwrap() error { return source.ErrUnauthorized }

type apiProblem struct {
	Category string              `json:"category"`
	Code     string              `json:"code"`
	Context  map[string][]string `json:"context"`
}

func missingScopes(data []byte, fallback string) error {
	var reply struct {
		apiProblem
		Errors []apiProblem `json:"errors"`
	}
	if json.Unmarshal(data, &reply) != nil {
		return nil
	}
	missing := map[string]bool{}
	found := false
	for _, p := range append(reply.Errors, reply.apiProblem) {
		found = found || p.Category == "MISSING_SCOPES" || p.Code == "MISSING_SCOPES" || p.Code == "MISSING_SCOPE"
		for _, k := range []string{"missingScopes", "requiredScopes"} {
			for _, s := range p.Context[k] {
				found = true
				missing[s] = true
			}
		}
	}
	if !found {
		return nil
	}
	e := &scopeFailure{}
	for _, name := range readScopes {
		if missing[name] {
			e.names = append(e.names, name)
		}
	}
	if len(e.names) == 0 && fallback != "" {
		e.names = strings.Split(fallback, ", ") // constructed only from fixed routes and known object kinds
	}
	return e
}

type pass struct {
	s             *Source
	secret        keychain.Secret
	setup         bool
	clock         source.Clock
	started       time.Time
	owner         owner
	domain        string
	zone          *time.Location
	stages        map[string]pipelines
	owners        map[string]owner
	trackers      map[string][]tracker
	checkpointDue map[string]bool // populated only from the committed cursor, never from a listing response
}

// call validates the full request before attaching the key. Retry and pacing are source-specific; limited
// supplies the redirect-refusing HTTP client, timeout and cancellable sleep. Raw replies never become errors.
func (p *pass) call(ctx context.Context, method, raw, scope string, in, out any) error {
	if err := p.allow(method, raw); err != nil {
		return err
	}
	var body []byte
	if in != nil {
		var err error
		body, err = json.Marshal(in)
		if err != nil {
			return errRequest
		}
	}
	search := method == http.MethodPost && strings.HasSuffix(raw, "/search")
	for attempt := 0; attempt < 3; attempt++ {
		if err := p.s.pacer.admit(ctx, search, p.s.http); err != nil {
			return err
		}
		status, data, err := p.roundTrip(ctx, method, raw, body)
		if err != nil {
			return err
		}
		switch status {
		case http.StatusOK, http.StatusMultiStatus:
			if status == http.StatusMultiStatus && !strings.HasSuffix(raw, "/batch/read") {
				return errBadReply
			}
			if json.Unmarshal(data, out) != nil || bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
				return errBadReply
			}
			return nil
		case http.StatusUnauthorized:
			return source.ErrUnauthorized
		case http.StatusForbidden:
			if err := missingScopes(data, scope); err != nil {
				return err
			}
		case http.StatusNotFound:
			return errMissing
		case http.StatusTooManyRequests:
			var reply struct {
				PolicyName string `json:"policyName"`
			}
			_ = json.Unmarshal(data, &reply)
			switch reply.PolicyName {
			case "DAILY":
				p.s.pacer.daily(p.s.http.Now())
				return rateLimit("DAILY")
			case "TEN_SECONDLY_ROLLING", "":
				if attempt == 2 {
					return rateLimit(reply.PolicyName)
				}
				if err := p.s.http.Pause(ctx, 10*time.Second); err != nil {
					return err
				}
				continue
			default:
				return rateLimit("other")
			}
		}
		return fmt.Errorf("%w (HTTP %d)", errRequest, status)
	}
	return errRequest
}

func (p *pass) roundTrip(ctx context.Context, method, raw string, body []byte) (int, []byte, error) {
	r, err := http.NewRequestWithContext(ctx, method, raw, bytes.NewReader(body))
	if err != nil {
		return 0, nil, errRequest
	}
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Accept", "application/json")
	p.secret.Authorize(r.Header)
	resp, err := p.s.http.HTTP.Do(r)
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, ctx.Err()
		}
		return 0, nil, errRequest
	}
	defer resp.Body.Close()
	p.clock.Note(resp.Header)
	if p.clock.First().After(p.started.Add(source.DateSkew)) {
		return 0, nil, source.ErrClock
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return 0, nil, &source.ScopeError{Family: "redirect"}
	}
	limit := int64(16 << 20) // A page of note or email replies, or one batch of property histories.
	if resp.StatusCode >= 400 {
		limit = 64 << 10
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return 0, nil, errBadReply
	}
	return resp.StatusCode, data, nil
}

func (p *pass) get(ctx context.Context, path, scope string, out any) error {
	return p.call(ctx, http.MethodGet, Origin+path, scope, nil, out)
}

func (p *pass) post(ctx context.Context, path, kind string, in, out any) error {
	return p.call(ctx, http.MethodPost, Origin+path, "crm.objects."+kind+".read", in, out)
}
