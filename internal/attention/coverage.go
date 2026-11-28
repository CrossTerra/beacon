package attention

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/coverage"
	"github.com/CrossTerra/beacon/internal/keychain"
)

// CoverageRequirement is a trusted source pin, not an inference from a source name or a report.
// There is no default: a Slack source requires channel reach even when it reads zero channels.
type CoverageRequirement uint8

const (
	NoChannelReach CoverageRequirement = iota + 1
	RequireChannelReach
)

type CoverageStatus string

const (
	CoverageLastObservedOK CoverageStatus = "last_observed_ok" // Healthy report, not current proof.
	CoverageMissing        CoverageStatus = "missing"
	CoverageStale          CoverageStatus = "stale"
	CoverageLimited        CoverageStatus = "limited"
	CoverageFailing        CoverageStatus = "failing"
	CoverageMismatched     CoverageStatus = "mismatched"
	CoverageInvalid        CoverageStatus = "invalid"
	CoverageUnavailable    CoverageStatus = "unavailable"
)

// SourceCoverage projects only a trusted source name and a fixed status, never a Signal coverage row.
type SourceCoverage struct {
	Source string         `json:"source"`
	Status CoverageStatus `json:"status"`
}

var (
	errCoverageLimited = errors.New("limited Signal coverage")
	errCoverageFailing = errors.New("failing Signal coverage")
)

type coverageCheck struct {
	status CoverageStatus
	until  time.Time
}

func (c *Client) checkCoverage(ctx context.Context, key keychain.Secret) ([]coverageCheck, error) {
	// Coverage is diagnostic; don't let a slow report spend the whole budget for the work reads.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	checks := make([]coverageCheck, 0, len(c.sources))
	for _, name := range c.sources {
		if ctx.Err() != nil {
			checks = append(checks, coverageCheck{status: CoverageUnavailable})
			continue
		}
		until, err := c.coverageUntil(ctx, key, name)
		if errors.Is(err, errUnauthorized) {
			return nil, err // A Signal authorization refusal isn't an ordinary coverage gap.
		}
		status := CoverageUnavailable
		switch err {
		case nil:
			if ctx.Err() == nil {
				status = CoverageLastObservedOK
			}
		case errNotFound:
			status = CoverageMissing
		case ErrStale:
			status = CoverageStale
		case errCoverageLimited:
			status = CoverageLimited
		case errCoverageFailing:
			status = CoverageFailing
		case ErrBinding:
			status = CoverageMismatched
		case ErrMalformed, ErrIncomplete:
			status = CoverageInvalid
		}
		checks = append(checks, coverageCheck{status, until})
	}
	return checks, nil
}

func (c *Client) coverageUntil(ctx context.Context, key keychain.Secret, name string) (time.Time, error) {
	subject := coverage.Subject(c.binding.HumanHandle, name)
	row, err := c.request(ctx, key, http.MethodGet, "/api/state", url.Values{"subject": {subject}}, nil)
	if err != nil {
		return time.Time{}, err
	}
	if field[string](row, "subject") != subject {
		return time.Time{}, ErrBinding
	}
	if row.null("state") {
		return time.Time{}, errNotFound
	}
	state := field[object](row, "state")
	if !isFalse(state, "sealed") {
		return time.Time{}, ErrMalformed
	}
	if !c.fromCollector(state) {
		return time.Time{}, ErrBinding
	}
	id, observed, version := field[string](state, "event_id"), instant(state, "observed_at"), field[string](state, "version")
	if !approval.ValidID(id, "evt") || observed.IsZero() || version != strconv.FormatInt(observed.UnixMilli(), 10) {
		return time.Time{}, ErrMalformed
	}
	fields := field[object](state, "fields")
	until, ttl, err := snapshotWindow(fields, observed, c.binding.Sources[name])
	if err != nil {
		return time.Time{}, err
	}
	if now := time.Now(); observed.After(now) || !now.Before(until) {
		return time.Time{}, ErrStale
	}

	// The state endpoint doesn't give the type or the reporting instance. Check the exact event that
	// carried the latest state; a same-named subject, or an open lease alone, isn't a coverage report.
	event, err := c.request(ctx, key, http.MethodGet, "/api/events/"+id, url.Values{"text": {"false"}}, nil)
	if err != nil {
		return time.Time{}, err
	}
	eventState := field[object](event, "state")
	if field[string](event, "id") != id || field[string](event, "subject") != subject || !c.fromCollector(event) ||
		field[string](event, "type") != "beacon.coverage" || field[string](event, "key") != subject+":"+version ||
		!event.null("sealed") || !instant(event, "occurred_at").Equal(observed) ||
		!instant(eventState, "observed_at").Equal(observed) || field[string](eventState, "version") != version ||
		!maps.EqualFunc(fields, field[object](eventState, "fields"), slices.Equal[json.RawMessage]) {
		return time.Time{}, ErrBinding
	}
	run := field[string](field[object](event, "metadata"), "run")
	if !validSubject(run) || strings.Contains(run, " ") || !strings.HasSuffix(run, ":heartbeat") || run == ":heartbeat" {
		return time.Time{}, ErrMalformed
	}

	heartbeat := coverage.HeartbeatName(c.binding.HumanHandle, name)
	beat, err := c.request(ctx, key, http.MethodGet, "/api/leases", url.Values{"name": {heartbeat}}, nil)
	if err != nil {
		return time.Time{}, err
	}
	if field[string](beat, "name") != heartbeat || field[string](beat, "run") != run ||
		!actorMatches(field[object](beat, "holder"), c.binding.CollectorID, "integration") {
		return time.Time{}, ErrBinding
	}
	held := field[*bool](beat, "held")
	acquired, renewed, expires := instant(beat, "acquired_at"), instant(beat, "renewed_at"), instant(beat, "expires_at")
	if held == nil || acquired.IsZero() || renewed.Before(acquired) || !expires.After(renewed) || expires.Sub(renewed) > ttl {
		return time.Time{}, ErrMalformed
	}
	if now := time.Now(); !*held || renewed.After(now) || !now.Before(expires) {
		return time.Time{}, ErrStale
	}
	if expires.Before(until) {
		until = expires
	}
	return until, nil
}

func (c *Client) fromCollector(o object) bool {
	return actorMatches(field[object](o, "actor"), c.binding.CollectorID, "integration") && o.null("by")
}

// This window ages out last-observed health. It cannot establish current coverage: a heartbeat may
// renew after a limited pass, and snapshots are written only on change and subject to MinSpacing.
func snapshotWindow(f object, observed time.Time, requirement CoverageRequirement) (time.Time, time.Duration, error) {
	switch field[string](f, "status") {
	case coverage.StatusLimited:
		return time.Time{}, 0, errCoverageLimited
	case coverage.StatusFailing:
		return time.Time{}, 0, errCoverageFailing
	case coverage.StatusOK:
	default:
		return time.Time{}, 0, ErrMalformed
	}
	for _, name := range []string{"cut", "history_expired", "paused", "rate_limited"} {
		flag := field[*bool](f, name)
		if flag == nil {
			return time.Time{}, 0, ErrMalformed
		}
		if *flag {
			return time.Time{}, 0, errCoverageLimited
		}
	}
	if _, present := f["failures"]; present {
		n := field[*int](f, "failures")
		if n == nil || *n < 0 {
			return time.Time{}, 0, ErrMalformed
		}
		if *n > 0 {
			return time.Time{}, 0, errCoverageFailing
		}
	}
	if _, present := f["failing_since"]; present {
		return time.Time{}, 0, errCoverageFailing
	}
	if _, present := f["names"]; present {
		warning := field[*string](f, "names")
		if warning == nil {
			return time.Time{}, 0, ErrMalformed
		}
		if *warning != "" {
			return time.Time{}, 0, errCoverageLimited
		}
	}
	success, every := instant(f, "last_success"), field[int64](f, "every_seconds")
	// Signal permits lease lifetimes up to one day. Bound every before converting to a duration.
	if success.IsZero() || success.After(observed) || every <= 0 || every > 86400/3 {
		return time.Time{}, 0, ErrMalformed
	}
	if _, present := f["last_failure"]; present {
		failure := instant(f, "last_failure")
		if failure.IsZero() || failure.After(observed) {
			return time.Time{}, 0, ErrMalformed
		}
		if !failure.Before(success) {
			return time.Time{}, 0, errCoverageFailing
		}
	}
	ttl := coverage.HeartbeatTTL(time.Duration(every) * time.Second)
	until := success.Add(ttl)
	oldest, err := channelsOldest(f, success, requirement)
	if err != nil {
		return time.Time{}, 0, err
	}
	if end := oldest.Add(coverage.Behind); !oldest.IsZero() && end.Before(until) {
		until = end
	}
	return until, ttl, nil
}

// Slack can have never-read or waiting channels, gaps or stale channel watermarks. A per-pass
// read count less than the total is normal for a rotating scan and is not by itself a gap.
func channelsOldest(f object, success time.Time, requirement CoverageRequirement) (time.Time, error) {
	if requirement != RequireChannelReach {
		if requirement == NoChannelReach && !hasChannelFields(f) {
			return time.Time{}, nil
		}
		return time.Time{}, ErrMalformed
	}
	// The reporter includes all counts and the behind flag even when every count is zero.
	total := field[*int](f, "channels_total")
	if total == nil || *total < 0 {
		return time.Time{}, ErrMalformed
	}
	for _, name := range []string{"channels_read", "channels_never", "channels_waiting", "channels_gaps"} {
		n := field[*int](f, name)
		if n == nil || *n < 0 || *n > *total {
			return time.Time{}, ErrMalformed
		}
		if name != "channels_read" && *n != 0 {
			return time.Time{}, errCoverageLimited
		}
	}
	behind := field[*bool](f, "channels_behind")
	if behind == nil {
		return time.Time{}, ErrMalformed
	}
	if *behind {
		return time.Time{}, errCoverageLimited
	}
	oldest := instant(f, "channels_oldest_read")
	_, hasOldest := f["channels_oldest_read"]
	if *total > 0 && oldest.IsZero() || oldest.After(success) || *total == 0 && hasOldest {
		return time.Time{}, ErrMalformed
	}
	return oldest, nil
}

func hasChannelFields(o object) bool {
	for key := range o {
		if strings.HasPrefix(key, "channels_") {
			return true
		}
	}
	return false
}
