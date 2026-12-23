// Package signal is Beacon's client for Signal's HTTP API. It writes events with POST /api/events, holds its send
// lease and its sources' heartbeats with POST /api/leases, reads the restricted subject prefixes with GET /api/restrictions, and checks a key with
// GET /api/me. To retitle a thread its
// own event opened, it reads that event (GET /api/events/{id}) and that thread (GET /api/threads/{id}). It reads no
// log.
package signal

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
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/signalpeer"
)

// Outcome is how Signal answered a write, once retries are done.
type Outcome string

const (
	// Written is 201: a new event.
	Written Outcome = "written"
	// Replayed is 200 with replayed: the same key and the same bytes were already written.
	Replayed Outcome = "replayed"
	// Conflict is 409 idempotency_conflict: the key holds a different request. It is final for that key.
	Conflict Outcome = "conflict"
	// Refused is any other final answer for this body: Signal will refuse the same bytes again.
	Refused Outcome = "refused"
)

// Result is Signal's answer to one write.
type Result struct {
	Outcome Outcome
	Status  int
	EventID string
	// Code is an allowlisted Signal error code, or other for an unrecognized refusal. Message is for local inspection.
	Code    string
	Message string
}

// SafeErrorCode returns a fixed code suitable for diagnostics. Signal's error.code is untrusted input.
func SafeErrorCode(raw string) string {
	switch raw {
	case "unauthorized", "forbidden", "not_found", "invalid", "parent_not_found", "ask_not_found",
		"link_not_found", "subject_not_found", "thread_not_found", "unthreaded_ask", "open_asks",
		"run_required", "owners_differ", "not_visible", "not_restricted", "state_differs", "state_unchanged",
		"instruction_not_found", "grant_not_found", "proposal_not_found", "payload_differs", "state_sealed",
		"sealed_not_found", "actor_required", "identity_not_found", "conflict", "idempotency_conflict", "gone",
		"rate_limited", "method_not_allowed", "too_large", "unsupported_media_type", "unavailable", "internal",
		"unreadable":
		return raw
	default:
		return "other"
	}
}

// ErrUnauthorized means the key was refused (401). Nothing will succeed until the key is fixed, so sending stops.
var ErrUnauthorized = errors.New("signal: the key was refused (401)")

// ErrUnavailable means the write did not get a final answer within the attempts allowed. The body stays pending.
var ErrUnavailable = errors.New("signal: no final answer; the body stays pending")

// ErrNoRead means the key may not read the restricted prefixes (403): it has no read scope.
var ErrNoRead = errors.New("signal: the key cannot read the restricted prefixes (403); it needs the read scope")

// Client writes events.
type Client struct {
	base             *url.URL
	http             *http.Client
	secret           keychain.Secret
	CapabilityPolicy signalpeer.CapabilityPolicy

	// Attempts is how many times one call tries before it gives up with ErrUnavailable.
	Attempts int
	// Backoff is the initial retry wait for 5xx, network errors and identity-move conflicts. It doubles up to MaxBackoff.
	Backoff    time.Duration
	MaxBackoff time.Duration
	// MaxRetryAfter caps how long a 429 makes the client wait.
	MaxRetryAfter time.Duration
	// Sleep waits, or returns the context's error. Tests replace it.
	Sleep func(ctx context.Context, d time.Duration) error
}

// New returns a client for the Signal at base. rt is the transport, which the caller wraps in the egress guard.
func New(base *url.URL, rt http.RoundTripper, secret keychain.Secret) *Client {
	return &Client{
		base:   base,
		secret: secret,
		http: &http.Client{
			Transport: rt,
			Timeout:   30 * time.Second,
			// A write is never followed elsewhere: a redirect is an answer, not a new destination.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		Attempts:      5,
		Backoff:       time.Second,
		MaxBackoff:    30 * time.Second,
		MaxRetryAfter: 2 * time.Minute,
		Sleep:         sleep,
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Write sends body to POST /api/events, retrying 429 after Retry-After and 5xx, network errors or an identity-move
// conflict with backoff. Every other 409 is final. Each attempt sends the same bytes.
func (c *Client) Write(ctx context.Context, body []byte) (Result, error) {
	backoff := c.Backoff
	var last error
	for attempt := 1; attempt <= c.Attempts; attempt++ {
		res, wait, err := c.once(ctx, body)
		if err == nil {
			return res, nil
		}
		var again retryable
		if !errors.As(err, &again) || ctx.Err() != nil {
			return Result{}, err
		}
		last = err
		if attempt == c.Attempts {
			break
		}
		if wait == 0 {
			wait = backoff
			backoff = min(backoff*2, c.MaxBackoff)
		}
		if err := c.Sleep(ctx, wait); err != nil {
			return Result{}, err
		}
	}
	return Result{}, fmt.Errorf("%w: %v", ErrUnavailable, last)
}

type retryable struct {
	status int
	code   string
}

func (r retryable) Error() string {
	if r.status == 0 {
		return "network error"
	}
	return fmt.Sprintf("status %d %s", r.status, r.code)
}

// once makes one attempt. A nil error is a final answer. A non-nil error may come with how long to wait.
func (c *Client) once(ctx context.Context, body []byte) (Result, time.Duration, error) {
	if err := c.checkEventCapabilities(body); err != nil {
		return Result{}, 0, err
	}
	u := c.base.JoinPath("/api/events")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return Result{}, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	c.authorize(req.Header)
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, 0, ctx.Err()
		}
		var denied *egress.DeniedError
		if errors.As(err, &denied) {
			return Result{}, 0, err
		}
		return Result{}, 0, retryable{}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		c.CapabilityPolicy.Observe404("collect_events")
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	var parsed struct {
		Event struct {
			ID string `json:"id"`
		} `json:"event"`
		Replayed bool `json:"replayed"`
		Error    struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &parsed)
	res := Result{Status: resp.StatusCode, EventID: parsed.Event.ID}
	code := SafeErrorCode(parsed.Error.Code)

	switch {
	case resp.StatusCode == http.StatusCreated && res.EventID != "":
		res.Outcome = Written
		return res, 0, nil
	case resp.StatusCode == http.StatusOK && parsed.Replayed && res.EventID != "":
		res.Outcome = Replayed
		return res, 0, nil
	case resp.StatusCode == http.StatusUnauthorized:
		return Result{}, 0, ErrUnauthorized
	case resp.StatusCode == http.StatusTooManyRequests:
		return Result{}, c.retryAfter(resp.Header.Get("Retry-After")), retryable{status: resp.StatusCode, code: code}
	case resp.StatusCode >= 500:
		return Result{}, 0, retryable{status: resp.StatusCode, code: code}
	case resp.StatusCode == http.StatusConflict && code == "conflict" && identityMoved(data):
		// The identity moved between resolving `by` and writing the event. Signal asks for the same request again.
		return Result{}, 0, retryable{status: resp.StatusCode, code: code}
	default:
		res.Outcome = Refused
		if resp.StatusCode == http.StatusConflict && code == "idempotency_conflict" {
			res.Outcome = Conflict
		}
		res.Code, res.Message = code, parsed.Error.Message
		return res, 0, nil
	}
}

func (c *Client) checkEventCapabilities(body []byte) error {
	if c.CapabilityPolicy.Gate == nil {
		return nil
	}
	caps := c.CapabilityPolicy.Gate()
	if caps.Unknown() {
		return nil
	}
	// Holding a lease is enforced by the caller. Event writes do not require
	// the lease API: the existing keyed claim path also uses this route.
	features := []string{"collect_events"}
	var b struct {
		Subject, Type string
		Sealed        json.RawMessage
	}
	if json.Unmarshal(body, &b) == nil {
		for _, stem := range []string{"gmail:", "calendar:", "drive:", "slack:dm:"} {
			if strings.HasPrefix(b.Subject, stem) {
				features = append(features, "personal_events")
				break
			}
		}
		if b.Type == "thread.titled" {
			features = append(features, "collector_retitle")
		}
		if b.Type == "beacon.status" {
			features = append(features, "collector_status_report")
		}
		if len(b.Sealed) != 0 {
			if name := caps.MissingFor("sealed_events"); name != "" {
				return signalpeer.MissingCapability(name)
			}
		}
	}
	for _, feature := range features {
		if name := caps.MissingFor(feature); name != "" {
			return signalpeer.MissingCapability(name)
		}
	}
	return nil
}

func identityMoved(data []byte) bool {
	var parsed struct {
		Error struct {
			Details struct {
				Field string `json:"field"`
			} `json:"details"`
		} `json:"error"`
	}
	return json.Unmarshal(data, &parsed) == nil && parsed.Error.Details.Field == "/by/identity"
}

func (c *Client) retryAfter(h string) time.Duration {
	d := time.Second
	if s, err := strconv.Atoi(h); err == nil && s > 0 {
		d = time.Duration(s) * time.Second
	} else if t, err := http.ParseTime(h); err == nil {
		d = time.Until(t)
	}
	return max(time.Second, min(d, c.MaxRetryAfter))
}

// Me is who a key is, from GET /api/me. It holds no secret.
type Me struct {
	// ID is the actor id (act_…). Handle is the handle without "@", when it has one.
	ID       string
	Type     string
	Handle   string
	WorksFor string
	Scopes   []string
}

// Me checks the key with GET /api/me. A 401 is ErrUnauthorized. Any other failure is ErrUnavailable. It makes one
// attempt: beacon key set stores the key only when this succeeds.
func (c *Client) Me(ctx context.Context) (Me, error) {
	if err := c.CapabilityPolicy.Gate.Require("key_set"); err != nil {
		return Me{}, err
	}
	u := c.base.JoinPath("/api/me")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Me{}, err
	}
	req.Header.Set("Accept", "application/json")
	c.authorize(req.Header)
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return Me{}, ctx.Err()
		}
		var denied *egress.DeniedError
		if errors.As(err, &denied) {
			return Me{}, err
		}
		return Me{}, ErrUnavailable
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return Me{}, ErrUnauthorized
	case http.StatusOK:
	default:
		return Me{}, ErrUnavailable
	}
	var parsed struct {
		Actor struct {
			ID       string `json:"id"`
			Type     string `json:"type"`
			Handle   string `json:"handle"`
			WorksFor string `json:"works_for"`
		} `json:"actor"`
		Scopes []string `json:"scopes"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil || parsed.Actor.ID == "" {
		return Me{}, ErrUnavailable
	}
	return Me{ID: parsed.Actor.ID, Type: parsed.Actor.Type, Handle: parsed.Actor.Handle, WorksFor: parsed.Actor.WorksFor, Scopes: parsed.Scopes}, nil
}

// ErrNotFound is a 404: Signal has no such event or thread, or the key may not see it.
var ErrNotFound = errors.New("signal: not found (404)")

var idPattern = regexp.MustCompile(`^(evt|thr)_[A-Za-z0-9]{1,64}$`)

// Opened is where one of Beacon's events landed, as Signal recorded it.
type Opened struct {
	// ThreadID is the thread the event is in now (thr_…), or "" when it is in none.
	ThreadID string
	// Number is the number of the thread this event opened, or 0 when it opened none: it landed in a thread that
	// already covered its subject, which someone else may have opened.
	Number int64
	// Title is the title this event opened that thread with.
	Title string
}

// Thread is a thread as Signal reads it now.
type Thread struct {
	ID     string
	Number int64
	Title  string
	// MergedInto is the thread this one was merged into, or "".
	MergedInto string
}

// EventOpened reads one event, GET /api/events/{id}, for whether it opened a thread. It makes one attempt.
func (c *Client) EventOpened(ctx context.Context, id string) (Opened, error) {
	var parsed struct {
		ThreadID *string `json:"thread_id"`
		Open     *struct {
			Number *int64  `json:"number"`
			Title  *string `json:"title"`
		} `json:"open"`
	}
	if err := c.get(ctx, "/api/events/", id, &parsed); err != nil {
		return Opened{}, err
	}
	var o Opened
	if parsed.ThreadID != nil {
		o.ThreadID = *parsed.ThreadID
	}
	if parsed.Open != nil && parsed.Open.Number != nil && parsed.Open.Title != nil {
		o.Number, o.Title = *parsed.Open.Number, *parsed.Open.Title
	}
	return o, nil
}

// Thread reads one thread, GET /api/threads/{id}. It makes one attempt.
func (c *Client) Thread(ctx context.Context, id string) (Thread, error) {
	var parsed struct {
		ID         string  `json:"id"`
		Number     int64   `json:"number"`
		Title      string  `json:"title"`
		MergedInto *string `json:"merged_into"`
	}
	if err := c.get(ctx, "/api/threads/", id, &parsed); err != nil {
		return Thread{}, err
	}
	if parsed.ID == "" || parsed.Number <= 0 {
		return Thread{}, ErrUnavailable
	}
	t := Thread{ID: parsed.ID, Number: parsed.Number, Title: parsed.Title}
	if parsed.MergedInto != nil {
		t.MergedInto = *parsed.MergedInto
	}
	return t, nil
}

// get reads one record by id. A 401 is ErrUnauthorized, a 404 ErrNotFound, anything else that is not a 200 with JSON
// ErrUnavailable.
func (c *Client) get(ctx context.Context, path, id string, dest any) error {
	if err := c.CapabilityPolicy.Gate.Require("collector_retitle"); err != nil {
		return err
	}
	if !idPattern.MatchString(id) {
		return ErrNotFound
	}
	u := c.base.JoinPath(path + id)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	c.authorize(req.Header)
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var denied *egress.DeniedError
		if errors.As(err, &denied) {
			return err
		}
		return ErrUnavailable
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusNotFound:
		return ErrNotFound
	default:
		return ErrUnavailable
	}
	if json.Unmarshal(data, dest) != nil {
		return ErrUnavailable
	}
	return nil
}

// Restrictions returns the restricted subject prefixes (`gmail:*`), from GET /api/restrictions. It makes one attempt:
// a failure is ErrUnauthorized, ErrNoRead or ErrUnavailable, and the caller sends nothing personal until a later
// pass reads them.
func (c *Client) Restrictions(ctx context.Context) ([]string, error) {
	if err := c.CapabilityPolicy.Gate.Require("restriction_review"); err != nil {
		return nil, err
	}
	u := c.base.JoinPath("/api/restrictions")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	c.authorize(req.Header)
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var denied *egress.DeniedError
		if errors.As(err, &denied) {
			return nil, err
		}
		return nil, ErrUnavailable
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, ErrUnauthorized
	case resp.StatusCode == http.StatusForbidden:
		return nil, ErrNoRead
	case resp.StatusCode == http.StatusNotFound:
		c.CapabilityPolicy.Observe404("restriction_review")
		return nil, ErrUnavailable
	case resp.StatusCode != http.StatusOK:
		return nil, ErrUnavailable
	}
	var parsed struct {
		Data []struct {
			Prefix string `json:"prefix"`
		} `json:"data"`
		NextCursor *string `json:"next_cursor"`
	}
	// A list Beacon cannot read whole is not proof of anything: fail closed.
	if err := json.Unmarshal(data, &parsed); err != nil || parsed.Data == nil || (parsed.NextCursor != nil && *parsed.NextCursor != "") {
		return nil, ErrUnavailable
	}
	out := make([]string, 0, len(parsed.Data))
	for _, d := range parsed.Data {
		out = append(out, d.Prefix)
	}
	return out, nil
}

// ErrNoLeases is a 404 from POST /api/leases: this Signal does not offer leases, and the caller claims by event.
var ErrNoLeases = errors.New("signal: leases are not offered (404)")

// LeaseResult is Signal's answer to a lease claim.
type LeaseResult struct {
	// Held is true when the caller holds the lease now, until ExpiresAt as Signal reckons it.
	Held      bool
	ExpiresAt time.Time
	// Status and Code are Signal's, for a refusal other than another holder.
	Status int
	Code   string
}

// LeaseRefused is a lease claim Signal refused for a reason other than another holder.
type LeaseRefused struct {
	Status int
	Code   string
}

func (e *LeaseRefused) Error() string {
	return fmt.Sprintf("Signal refused the lease with %d %s", e.Status, e.Code)
}

// ClaimLease claims or renews the lease name for run, for ttl, with POST /api/leases (Signal DEC-280). A lease is a
// row, not an event: it writes nothing into the log and opens no ask. Held is false when another holder has it. A 404
// is ErrNoLeases, a 401 ErrUnauthorized, another refusal *LeaseRefused, and no final answer ErrUnavailable. 429, 5xx
// and network errors are retried as a write is.
func (c *Client) ClaimLease(ctx context.Context, name, run string, ttl time.Duration) (LeaseResult, error) {
	if err := c.CapabilityPolicy.Gate.Require("collector_leases"); err != nil {
		return LeaseResult{}, err
	}
	body, err := json.Marshal(struct {
		Name       string `json:"name"`
		Run        string `json:"run"`
		TTLSeconds int64  `json:"ttl_seconds"`
	}{name, run, int64(ttl / time.Second)})
	if err != nil {
		return LeaseResult{}, err
	}
	backoff := c.Backoff
	var last error
	for attempt := 1; attempt <= c.Attempts; attempt++ {
		res, wait, err := c.leaseOnce(ctx, body)
		if err == nil {
			return res, nil
		}
		var again retryable
		if !errors.As(err, &again) || ctx.Err() != nil {
			return LeaseResult{}, err
		}
		last = err
		if attempt == c.Attempts {
			break
		}
		if wait == 0 {
			wait = backoff
			backoff = min(backoff*2, c.MaxBackoff)
		}
		if err := c.Sleep(ctx, wait); err != nil {
			return LeaseResult{}, err
		}
	}
	return LeaseResult{}, fmt.Errorf("%w: %v", ErrUnavailable, last)
}

// LeaseDiscovery is implemented by lease clients with a live capability list.
type LeaseDiscovery interface {
	LeaseRoutes() (probe, claims bool, err error)
}

// LeaseRetry is the 404 backoff shared by send leases and heartbeats. A new
// advertisement supersedes an unknown-list 404, not an advertised-route 404.
type LeaseRetry struct {
	until      time.Time
	advertised bool
}

func (r *LeaseRetry) Ready(now time.Time, advertised bool) bool {
	if advertised && !r.advertised {
		r.until = time.Time{}
	}
	return !now.Before(r.until)
}

func (r *LeaseRetry) NotFound(now time.Time, advertised bool) {
	r.until, r.advertised = now.Add(time.Hour), advertised
}

// LeaseRoutes reports whether to try the row API and whether to allow a keyed
// event claim. With no list, both are possible; a known list selects one.
func (c *Client) LeaseRoutes() (probe, claims bool, err error) {
	if c.CapabilityPolicy.Gate == nil {
		return true, true, nil
	}
	caps := c.CapabilityPolicy.Gate()
	if caps.Unknown() {
		return true, true, nil
	}
	if !caps.Compatible() {
		// The incompatible format rules out both routes. Report the preferred
		// lease capability, not the first alternative in the contract.
		return false, false, signalpeer.MissingCapability("collector.leases")
	}
	if missing := caps.MissingFor("send_lease"); missing != "" {
		return false, false, signalpeer.MissingCapability(missing)
	}
	if caps.Has("collector.leases") {
		return true, false, nil
	}
	return false, true, nil
}

func (c *Client) leaseOnce(ctx context.Context, body []byte) (LeaseResult, time.Duration, error) {
	u := c.base.JoinPath("/api/leases")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return LeaseResult{}, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	c.authorize(req.Header)
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return LeaseResult{}, 0, ctx.Err()
		}
		var denied *egress.DeniedError
		if errors.As(err, &denied) {
			return LeaseResult{}, 0, err
		}
		return LeaseResult{}, 0, retryable{}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var parsed struct {
		Held      bool   `json:"held"`
		ExpiresAt string `json:"expires_at"`
		Error     struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &parsed)
	code := SafeErrorCode(parsed.Error.Code)
	switch {
	case resp.StatusCode == http.StatusOK:
		exp, err := time.Parse(time.RFC3339, parsed.ExpiresAt)
		if err != nil || !parsed.Held {
			return LeaseResult{}, 0, &LeaseRefused{Status: resp.StatusCode, Code: "unreadable"}
		}
		return LeaseResult{Held: true, ExpiresAt: exp}, 0, nil
	case resp.StatusCode == http.StatusConflict:
		return LeaseResult{Status: resp.StatusCode, Code: code}, 0, nil
	case resp.StatusCode == http.StatusNotFound:
		c.CapabilityPolicy.Observe404("collector_leases")
		return LeaseResult{}, 0, ErrNoLeases
	case resp.StatusCode == http.StatusUnauthorized:
		return LeaseResult{}, 0, ErrUnauthorized
	case resp.StatusCode == http.StatusTooManyRequests:
		return LeaseResult{}, c.retryAfter(resp.Header.Get("Retry-After")), retryable{status: resp.StatusCode, code: code}
	case resp.StatusCode >= 500:
		return LeaseResult{}, 0, retryable{status: resp.StatusCode, code: code}
	default:
		return LeaseResult{}, 0, &LeaseRefused{Status: resp.StatusCode, Code: code}
	}
}

func (c *Client) authorize(h http.Header) {
	h.Set("User-Agent", buildinfo.UserAgent(buildinfo.Collector))
	c.secret.Authorize(h)
}
