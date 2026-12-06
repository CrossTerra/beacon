// Package lease keeps one Beacon instance per person sending (DEC-25, DEC-39).
//
// Where Signal offers leases (POST /api/leases, Signal DEC-280), the lease is a row there, not an event: the instance
// claims "beacon:lease:<person>" for three periods and renews it once a period, and another instance gets 409 until the
// holder stops renewing. Nothing is written into the log and no ask opens.
//
// Where Signal advertises event claims but not the lease API, or an unknown server answers 404, the lease is a
// claim per period. After a 404 the API is asked again an hour later. Time is cut
// into periods of a fixed length. The lease for period N is the Signal claim with key
// "claim:beacon:lease:<person>:<N>": a key holds one event only, so one instance holds each period. The instance that
// holds period N claims N+1 during N, so it keeps the lease for as long as it runs. Another instance tries the current
// period each time it runs, gets 409 idempotency_conflict while the lease is held, and takes the lease within two
// periods of the holder stopping. A claim asks no one and closes nothing.
//
// An earlier version made each claim an ask to Beacon itself. Once the lease is held, one event closes the asks those
// left open. Claims and that event are request bodies like any other: they go through the outbox, and a retry sends
// the stored bytes. A lease row is not an event and is not in the outbox: renewing it sends the same name, run and
// period each time.
package lease

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/outbox"
	"github.com/CrossTerra/beacon/internal/signal"
)

// Writer writes one body to Signal.
type Writer interface {
	Write(ctx context.Context, body []byte) (signal.Result, error)
}

// API is Signal's lease API.
type API interface {
	ClaimLease(ctx context.Context, name, run string, ttl time.Duration) (signal.LeaseResult, error)
}

// Threads reads where one of Beacon's events landed, so the old claims' thread can be archived.
type Threads interface {
	EventOpened(ctx context.Context, id string) (signal.Opened, error)
	Thread(ctx context.Context, id string) (signal.Thread, error)
}

// Lease is this instance's view of the lease.
type Lease struct {
	Outbox *outbox.Outbox
	Writer Writer
	Person string // "@handle" or "act_…"
	Run    string // names this instance, the same across restarts
	Period time.Duration
	Now    func() time.Time
	// API, when set, holds the lease as a row in Signal. Only with an unknown
	// list does a 404 fall back to claims. The API is asked again an hour later.
	API API
	// Threads, when set with API, archives the thread the old claims are in once they are closed.
	Threads Threads

	// retryAPI is when the API may be asked again after a 404.
	retryAPI        time.Time
	retryAdvertised bool // the 404 occurred while the row API was advertised
	// held, until and renew are the lease row as this process last claimed it.
	held         bool
	until, renew time.Time
}

// ErrRefused means Signal refused a claim for a reason other than another instance holding it.
var ErrRefused = errors.New("lease: Signal refused the claim")

// RefusedError is Signal's refusal of a claim: its status and error code.
type RefusedError struct {
	Status int
	Code   string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("Signal refused the lease claim with %d %s", e.Status, e.Code)
}

// Is makes errors.Is(err, ErrRefused) true.
func (e *RefusedError) Is(target error) bool { return target == ErrRefused }

// Subject is the subject lease claims are written about.
func Subject(person string) string {
	return "beacon:lease:" + strings.TrimPrefix(person, "@")
}

// Key is the claim key for period p.
func (l *Lease) Key(p int64) string {
	return "claim:" + Subject(l.Person) + ":" + strconv.FormatInt(p, 10)
}

func (l *Lease) period(t time.Time) int64 { return t.Unix() / int64(l.Period/time.Second) }

// end is when period p ends.
func (l *Lease) end(p int64) time.Time { return time.Unix((p+1)*int64(l.Period/time.Second), 0) }

// expire marks pending claims for periods before p as expired: they can no longer be held, and would otherwise stay
// pending for ever.
func (l *Lease) expire(p int64) error {
	prefix := "claim:" + Subject(l.Person) + ":"
	for _, e := range l.Outbox.Pending() {
		if e.Kind != outbox.Lease || !strings.HasPrefix(e.Key, prefix) {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimPrefix(e.Key, prefix), 10, 64)
		if err != nil || n < p {
			if err := l.Outbox.Expire(e.Key); err != nil {
				return err
			}
		}
	}
	return nil
}

// Status is what Ensure found.
type Status struct {
	Held bool
	// Period is the current period, and Until when the lease as held now runs out.
	Period int64
	Until  time.Time
}

// Ensure makes sure this instance holds the current period if it can, and claims the next one ahead. It reports
// whether this instance holds the lease now. An error says why it could not find out: Signal was unreachable
// (signal.ErrUnavailable), the key was refused (signal.ErrUnauthorized), Signal refused the claim (ErrRefused), or
// the period ended first (context.DeadlineExceeded). With no error and Held false, another instance holds it.
func (l *Lease) Ensure(ctx context.Context) (Status, error) {
	if l.Period < time.Minute {
		return Status{}, errors.New("lease: period under a minute")
	}
	p := l.period(l.Now())
	st := Status{Period: p}
	probe, claims := l.API != nil, true
	if api, ok := l.API.(signal.LeaseDiscovery); ok {
		var err error
		probe, claims, err = api.LeaseRoutes()
		if err != nil {
			return st, err
		}
	}
	advertised := probe && !claims
	if advertised && !l.retryAdvertised {
		// Positive discovery supersedes an older 404 that merely selected
		// legacy claims. A 404 from an advertised route still backs off.
		l.retryAPI = time.Time{}
	}
	// An instance that already holds this period and the next by claim keeps them: it asks Signal nothing until it
	// would claim again. Then it tries the lease API first.
	if probe && !l.Now().Before(l.retryAPI) && (!claims || !(l.claimed(p) && l.claimed(p+1))) {
		done, err := l.ensureRow(ctx, &st, advertised)
		if done || err != nil {
			return st, err
		}
	}
	if !claims {
		return st, signal.ErrNoLeases
	}
	if err := l.expire(p); err != nil {
		return st, err
	}
	held, err := l.claim(ctx, p)
	if err != nil || !held {
		return st, err
	}
	st.Held = true
	st.Until = l.end(p)
	next, err := l.claim(ctx, p+1)
	if err != nil {
		return st, err
	}
	if next {
		st.Until = l.end(p + 1)
	}
	return st, l.closeClaims(ctx, st.Until)
}

// apiRetry is how long after a 404 the lease API is asked again.
const apiRetry = time.Hour

// claimed reports whether the outbox shows this instance holding period p by claim.
func (l *Lease) claimed(p int64) bool {
	e, ok := l.Outbox.Get(l.Key(p))
	return ok && (e.State == outbox.Sent || e.State == outbox.Replayed)
}

// Name is the lease's name in Signal's lease API.
func Name(person string) string { return Subject(person) }

// ensureRow holds the lease as a row in Signal. It renews once a period, for three periods (Signal asks for a renewal
// at about a third of the lease), so a holder that stops is replaced within three periods. done is false when Signal offers no leases: the caller claims by event.
func (l *Lease) ensureRow(ctx context.Context, st *Status, advertised bool) (bool, error) {
	start := l.Now()
	if l.held && start.Before(l.renew) && start.Before(l.until) {
		st.Held, st.Until = true, l.until
		return true, nil
	}
	res, err := l.API.ClaimLease(ctx, Name(l.Person), l.Run, rowPeriods*l.Period)
	var refused *signal.LeaseRefused
	switch {
	case errors.Is(err, signal.ErrNoLeases):
		l.held = false
		l.retryAPI, l.retryAdvertised = start.Add(apiRetry), advertised
		return false, nil
	case errors.As(err, &refused):
		l.held = false
		return true, &RefusedError{Status: refused.Status, Code: refused.Code}
	case err != nil:
		l.held = false
		return true, err
	case !res.Held:
		l.held = false
		return true, nil
	}
	// The local clock bounds every write; Signal's expiry is the later bound, so the earlier one is used.
	l.held, l.until, l.renew = true, start.Add(rowPeriods*l.Period), start.Add(l.Period)
	if !res.ExpiresAt.IsZero() && res.ExpiresAt.Before(l.until) {
		l.until = res.ExpiresAt
	}
	st.Held, st.Until = true, l.until
	if err := l.closeClaims(ctx, l.until); err != nil {
		return true, err
	}
	return true, l.archive(ctx, l.until)
}

// rowPeriods is how many periods a lease row is claimed for; it is renewed every period.
const rowPeriods = 3

// archive archives the thread the old claims are in, once: after the event that closed them was written, so the old
// claims leave Signal's lists and search. That is the thread Beacon's first claim opened, and only while it is still
// that thread: one merged into another conversation is left alone, so no other thread is archived. Like the close, it
// never costs the lease. A thread a person unarchives later is not archived again.
func (l *Lease) archive(ctx context.Context, until time.Time) error {
	if l.Threads == nil || !l.Now().Before(until) {
		return nil
	}
	prefix := Subject(l.Person) + ":archived:"
	closed, firstClaim := "", ""
	for _, e := range l.Outbox.Entries() {
		switch {
		case e.Kind != outbox.Lease:
		case strings.HasPrefix(e.Key, prefix):
			if e.State == outbox.Pending {
				ctx, cancel := context.WithTimeout(ctx, until.Sub(l.Now()))
				defer cancel()
				return l.send(ctx, e.Key, e.Body)
			}
			return nil
		case strings.HasPrefix(e.Key, Subject(l.Person)+":closed:") && (e.State == outbox.Sent || e.State == outbox.Replayed) && e.EventID != "":
			closed = e.EventID
		case firstClaim == "" && strings.HasPrefix(e.Key, "claim:"+Subject(l.Person)+":") && (e.State == outbox.Sent || e.State == outbox.Replayed) && e.EventID != "":
			firstClaim = e.EventID
		}
	}
	if closed == "" || firstClaim == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(l.Now()))
	defer cancel()
	opened, err := l.Threads.EventOpened(ctx, firstClaim)
	if err != nil || opened.ThreadID == "" || opened.Number == 0 {
		return nil
	}
	th, err := l.Threads.Thread(ctx, opened.ThreadID)
	if err != nil || th.Number != opened.Number || th.MergedInto != "" {
		return nil
	}
	n := strconv.FormatInt(th.Number, 10)
	key := prefix + n
	body, err := json.Marshal(struct {
		Subject string `json:"subject"`
		Type    string `json:"type"`
		Key     string `json:"key"`
	}{"signal:thread:" + n, "thread.archived", key})
	if err != nil {
		return err
	}
	if err := l.Outbox.Append(outbox.Lease, key, Subject(l.Person), "", body); err != nil {
		return err
	}
	return l.send(ctx, key, body)
}

// openClaims are the keys of this person's sent claims that ask someone and that no body in the outbox closes, oldest
// first: what earlier versions, whose claims were asks, left open.
func (l *Lease) openClaims() []string {
	prefix := "claim:" + Subject(l.Person) + ":"
	closed := map[string]bool{}
	entries := l.Outbox.Entries()
	for _, e := range entries {
		if e.State == outbox.Rejected || e.State == outbox.Superseded {
			continue
		}
		for _, c := range e.Closes {
			closed[c] = true
		}
	}
	var out []string
	for _, e := range entries {
		if e.Kind == outbox.Lease && strings.HasPrefix(e.Key, prefix) && e.Asks && !closed[e.Key] &&
			(e.State == outbox.Sent || e.State == outbox.Replayed) {
			out = append(out, e.Key)
		}
	}
	return out
}

// closesMax is how many asks one body closes, as for events.
const closesMax = 20

// closeClaims writes one event that closes the open claims, at most closesMax, and sends it, or resends the one a
// previous renewal left pending. It runs once the lease is held, and never costs it: a body Signal does not answer
// stays pending for the next renewal, and one it refuses is recorded and not written again. Only a failure to record
// is an error.
func (l *Lease) closeClaims(ctx context.Context, until time.Time) error {
	if !l.Now().Before(until) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(l.Now()))
	defer cancel()
	prefix := Subject(l.Person) + ":closed:"
	for _, e := range l.Outbox.Pending() {
		if e.Kind == outbox.Lease && strings.HasPrefix(e.Key, prefix) {
			return l.send(ctx, e.Key, e.Body)
		}
	}
	open := l.openClaims()
	if len(open) == 0 {
		return nil
	}
	if len(open) > closesMax {
		open = open[:closesMax]
	}
	sum := sha256.Sum256([]byte(strings.Join(open, "\n")))
	key := prefix + hex.EncodeToString(sum[:8])
	if _, ok := l.Outbox.Get(key); ok {
		return nil
	}
	var b closeBody
	b.Subject = Subject(l.Person)
	b.Type = "beacon.lease_moved"
	b.Key = key
	b.Open.Title = "Beacon lease for " + l.Person
	for _, k := range open {
		b.Closes = append(b.Closes, ref{Key: k})
	}
	// Nobody did the work they asked for: Beacon withdraws them.
	b.Outcome = "withdrawn"
	b.Metadata.Run = l.Run
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	if err := l.Outbox.Append(outbox.Lease, key, Subject(l.Person), "", body); err != nil {
		return err
	}
	return l.send(ctx, key, body)
}

// send writes a stored lease body and records Signal's answer. A refusal is recorded and not sent again; no answer
// leaves it pending. Only a failure to record is returned.
func (l *Lease) send(ctx context.Context, key string, body []byte) error {
	res, err := l.Writer.Write(ctx, body)
	if err != nil {
		return nil
	}
	switch res.Outcome {
	case signal.Written:
		return l.Outbox.Mark(key, outbox.Sent, res.EventID, res.Status, "", "")
	case signal.Replayed:
		return l.Outbox.Mark(key, outbox.Replayed, res.EventID, res.Status, "", "")
	}
	return l.Outbox.Mark(key, outbox.Rejected, "", res.Status, res.Code, res.Message)
}

type closeBody struct {
	Subject string `json:"subject"`
	Type    string `json:"type"`
	Key     string `json:"key"`
	Open    struct {
		Title string `json:"title"`
	} `json:"open"`
	Closes   []ref  `json:"closes"`
	Outcome  string `json:"outcome"`
	Metadata struct {
		Run string `json:"run"`
	} `json:"metadata"`
}

// claim makes sure a claim for p was sent, and reports whether it is this instance's.
func (l *Lease) claim(ctx context.Context, p int64) (bool, error) {
	key := l.Key(p)
	e, ok := l.Outbox.Get(key)
	if !ok {
		body, err := l.body(p)
		if err != nil {
			return false, err
		}
		if err := l.Outbox.Append(outbox.Lease, key, Subject(l.Person), "", body); err != nil {
			return false, err
		}
		e, _ = l.Outbox.Get(key)
	}
	switch e.State {
	case outbox.Sent, outbox.Replayed:
		return true, nil
	case outbox.Rejected:
		if e.Code != "idempotency_conflict" {
			return false, &RefusedError{Status: e.Status, Code: e.Code}
		}
		return false, nil
	case outbox.Expired:
		return false, nil
	}
	// A claim is worth nothing once its period has ended, so its write, with its retries, ends then too.
	wctx, cancel := context.WithTimeout(ctx, l.end(p).Sub(l.Now()))
	defer cancel()
	res, err := l.Writer.Write(wctx, e.Body)
	if err != nil {
		return false, err
	}
	switch res.Outcome {
	case signal.Written:
		return true, l.Outbox.Mark(key, outbox.Sent, res.EventID, res.Status, "", "")
	case signal.Replayed:
		return true, l.Outbox.Mark(key, outbox.Replayed, res.EventID, res.Status, "", "")
	case signal.Conflict:
		return false, l.Outbox.Mark(key, outbox.Rejected, "", res.Status, res.Code, res.Message)
	default:
		if err := l.Outbox.Mark(key, outbox.Rejected, "", res.Status, res.Code, res.Message); err != nil {
			return false, err
		}
		return false, &RefusedError{Status: res.Status, Code: res.Code}
	}
}

type ref struct {
	Key string `json:"key"`
}

type claimBody struct {
	Subject string `json:"subject"`
	Type    string `json:"type"`
	Key     string `json:"key"`
	Open    struct {
		Title string `json:"title"`
	} `json:"open"`
	Metadata struct {
		Run           string `json:"run"`
		PeriodStart   string `json:"period_start"`
		PeriodSeconds int64  `json:"period_seconds"`
	} `json:"metadata"`
}

// body builds the claim for p. It depends only on the person, the run, the period and the outbox, so a retry from
// this instance is the same request and replays.
func (l *Lease) body(p int64) ([]byte, error) {
	var b claimBody
	b.Subject = Subject(l.Person)
	b.Type = "beacon.lease_claimed"
	b.Key = l.Key(p)
	b.Open.Title = "Beacon lease for " + l.Person
	// A claim asks no one and closes nothing: it is bookkeeping, not work. The asks earlier claims left are closed by
	// their own event (closeClaims), which is never dropped as a claim can be when its period ends.
	secs := int64(l.Period / time.Second)
	b.Metadata.Run = l.Run
	b.Metadata.PeriodStart = time.Unix(p*secs, 0).UTC().Format(time.RFC3339)
	b.Metadata.PeriodSeconds = secs
	return json.Marshal(b)
}

// InstanceFile is the file in the state directory naming this instance.
const InstanceFile = "instance"

// Instance returns this instance's id, creating it on first use. It stays the same across restarts, so a restarted
// instance replays its own claim instead of losing the lease to itself.
func Instance(dir string) (string, error) {
	path := filepath.Join(dir, InstanceFile)
	data, err := os.ReadFile(path)
	if err == nil {
		id := strings.TrimSpace(string(data))
		if id == "" {
			return "", fmt.Errorf("lease: %s is empty", path)
		}
		return id, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b[:])
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(id + "\n"); err != nil {
		f.Close()
		return "", err
	}
	return id, f.Close()
}
