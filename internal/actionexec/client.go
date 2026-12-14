package actionexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/vault"
)

const (
	maxResponse = 4 << 20
	// One allowance for all provider reads, not per page. /freeze preflight can wait up to the
	// vault allowance plus this deadline (42s), subject to a shorter parent. Synchronous callers
	// still wait for the vault to return, plus up to 12s for provider reads: at most 12s more.
	readDeadline           = 12 * time.Second
	preflightVaultDeadline = 30 * time.Second
	// Intake waits this long for the vault, then has its own provider deadline: the socket client waits ten seconds.
	intakeVaultDeadline = 4 * time.Second
	actionTimeout       = 25 * time.Second
)

func refusal(code string) approval.Refusal { return approval.Refusal{Code: code} }

var (
	errProviderReadDeadline = errors.New("provider read deadline")
	errPreflightVault       = errors.New("preflight vault deadline")
	errIntakeVault          = errors.New("intake vault deadline")
)

func providerReadContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(ctx, readDeadline, errProviderReadDeadline)
}

// ErrRecoveryQuota means an automatic read-back did not obtain a metered GET. The sweep retries that
// item first next pass and must not treat it as a service failure.
var ErrRecoveryQuota = errors.New("recovery read quota")

func quotaDenied(err error) bool {
	var r approval.Refusal
	return errors.As(err, &r) && r.Code == "busy"
}

// oneLine bounds display-only provider labels. The review template also reveals controls and escapes HTML.
func oneLine(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.NewReplacer("\n", " ", "\r", " ", "\t", " ").Replace(s))
	seen := 0
	for i := range s {
		if seen == maxRunes {
			return s[:i]
		}
		seen++
	}
	return s
}

type budget struct {
	mu      sync.Mutex
	reads   []time.Time
	perHour int
	slots   chan struct{}
	// opens bounds intake vault opens, which can outlive the request and its slot. See reserveOpen.
	opens chan struct{}

	// Foreground budgets also gate low-priority work. Never hold this lock
	// across I/O, and never make foreground reads wait for a background batch.
	priority sync.Mutex
	idleWork context.CancelFunc
}

func newBudget(perHour, concurrent int) *budget {
	return &budget{perHour: perHour, slots: make(chan struct{}, concurrent), opens: make(chan struct{}, concurrent)}
}

func (b *budget) enter() (func(), error) {
	b.priority.Lock()
	defer b.priority.Unlock()
	select {
	case b.slots <- struct{}{}:
		if b.idleWork != nil {
			b.idleWork()
		}
		return func() {
			b.priority.Lock()
			<-b.slots
			b.priority.Unlock()
		}, nil
	default:
		return nil, approval.ErrReadSlotBusy
	}
}

func (b *budget) whileIdle(parent context.Context) (context.Context, func(), bool) {
	b.priority.Lock()
	defer b.priority.Unlock()
	if len(b.slots) != 0 || b.idleWork != nil || parent.Err() != nil {
		return nil, nil, false
	}
	ctx, cancel := context.WithCancel(parent)
	b.idleWork = cancel
	return ctx, func() {
		b.priority.Lock()
		b.idleWork = nil
		cancel()
		b.priority.Unlock()
	}, true
}

func (b *budget) take(at time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reads = slices.DeleteFunc(b.reads, func(read time.Time) bool { return at.Sub(read) >= time.Hour })
	if len(b.reads) >= b.perHour {
		return refusal("busy")
	}
	b.reads = append(b.reads, at)
	return nil
}

type provider struct {
	dir                        string
	binding                    vault.Binding
	now                        func() time.Time
	client                     *http.Client
	preflight, final, recovery *budget
	read                       func() (keychain.Secret, error)
	write                      func([]byte) (keychain.Secret, error)
	reportCredentialPanic      func()            // fixed diagnostic, configured before serving
	mergeJournal               *approval.Journal // GitHub only; configured before serving
	saving                     sync.Mutex
	recovering                 sync.Map // only holds IDs of read-backs in flight
}

func newProvider(b vault.Binding, dir string, now func() time.Time, transport func([]string) http.RoundTripper, preflight *budget) *provider {
	u, _ := url.Parse(b.Origin)
	return &provider{dir: dir, binding: b, now: now,
		preflight: preflight, final: newBudget(120, 2), recovery: newBudget(60, 2),
		client: providerHTTP([]string{egress.Address(u)}, transport),
		read:   func() (keychain.Secret, error) { return keychain.ReadAction(dir, b) },
		write:  func(k []byte) (keychain.Secret, error) { return keychain.UnsealActionWrite(dir, b, k) },
	}
}

func providerHTTP(allowed []string, transport func([]string) http.RoundTripper) *http.Client {
	var rt http.RoundTripper
	if transport == nil {
		rt = egress.Transport(allowed)
	} else {
		rt = egress.Guard(allowed, transport(allowed))
	}
	return &http.Client{Transport: rt, Timeout: actionTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (p *provider) store(read, write keychain.Secret, key []byte) error {
	p.saving.Lock()
	defer p.saving.Unlock()
	if matches, err := keychain.InUnattended(p.dir, write); err != nil {
		return refusal("credential_unavailable")
	} else if matches {
		return refusal("same_credential")
	}
	// Don't move an existing sealed credential into the unattended vault during rotation.
	if old, err := keychain.UnsealActionWrite(p.dir, p.binding, key); err == nil {
		defer old.Clear()
		if old.Same(read) {
			return refusal("same_credential")
		}
	}
	if err := keychain.StoreActionRead(p.dir, p.binding, read); err != nil {
		return refusal("credential_unavailable")
	}
	if err := keychain.StoreActionWrite(p.dir, p.binding, write, key); err != nil {
		return refusal("credential_unavailable")
	}
	return nil
}

func (p *provider) Unlock(f *approval.Frozen, key []byte) (keychain.Secret, error) {
	if !p.bound(f) {
		return keychain.Secret{}, refusal("destination_changed")
	}
	if len(key) != 32 {
		return keychain.Secret{}, refusal("credential_unavailable")
	}
	write, err := p.write(key)
	if err != nil || !p.checkWrite(write) {
		write.Clear()
		return keychain.Secret{}, refusal("credential_unavailable")
	}
	return write, nil
}

func (p *provider) checkWrite(write keychain.Secret) bool {
	if !keychain.ActionToken(write) {
		return false
	}
	read, err := p.read()
	defer read.Clear()
	if err != nil || !keychain.ActionToken(read) || write.Same(read) {
		return false
	}
	if matches, err := keychain.InUnattended(p.dir, write); err != nil || matches {
		return false
	}
	return true
}

// MatchesWindowBinding checks the exact provider slot for each frozen approval in the sheet.
func (p *provider) MatchesWindowBinding(f *approval.Frozen) bool { return p.bound(f) }

func (p *provider) bound(f *approval.Frozen) bool {
	return f != nil && f.Origin == p.binding.Origin && f.Account == p.binding.Account &&
		(p.binding.Workspace == "" || f.Destination["workspace"] == p.binding.Workspace)
}

func (p *provider) reader() (keychain.Secret, error) {
	token, err := p.read()
	if err != nil || !keychain.ActionToken(token) {
		token.Clear()
		return keychain.Secret{}, refusal("credential_unavailable")
	}
	return token, nil
}

// A vault open cannot be canceled. Transfer the secret and slot together, or clear and
// release them in the worker if the caller has already stopped waiting. Never buffer a secret.
func (p *provider) preflightCredential(parent context.Context) (keychain.Secret, func(), error) {
	return p.readCredential(parent, p.preflight, false)
}

func (p *provider) readCredential(parent context.Context, reads *budget, chargeOpen bool) (keychain.Secret, func(), error) {
	if parent.Err() != nil {
		return keychain.Secret{}, nil, refusal("unavailable")
	}
	leave, err := reads.enter()
	if err != nil {
		return keychain.Secret{}, nil, err
	}
	if chargeOpen {
		if err := reads.take(p.now()); err != nil {
			leave()
			return keychain.Secret{}, nil, err
		}
	}
	if !approval.BoundsCredentialWait(parent) {
		handedOff := false
		defer func() {
			if !handedOff {
				leave()
			}
		}()
		read, err := p.reader()
		if err != nil {
			return keychain.Secret{}, nil, err
		}
		handedOff = true
		return read, func() { read.Clear(); leave() }, nil
	}
	ctx, cancel := context.WithTimeoutCause(parent, preflightVaultDeadline, errPreflightVault)
	defer cancel()
	timing := approval.ReviewTimingFrom(parent)
	var started time.Time
	if timing != nil {
		started = time.Now()
	}
	type credential struct {
		read     keychain.Secret
		err      error
		panicked bool
	}
	result := make(chan credential)
	go func() {
		var c credential
		finished := false
		defer func() {
			if !finished {
				_ = recover() // Never retain or log the panic value or stack.
				c.panicked = true
				c.err = approval.Refusal{Code: "credential_unavailable", Detail: "Beacon could not read the vault credential."}
				if p.reportCredentialPanic != nil {
					defer p.reportCredentialPanic() // Reply and release before writing a diagnostic.
				}
			}
			// Only a successful read transfers the slot with its secret to the waiter.
			if c.err != nil {
				c.read.Clear()
				c.read = keychain.Secret{}
				leave()
			}
			select {
			case result <- c:
			case <-ctx.Done():
				if c.err == nil {
					c.read.Clear()
					leave()
				}
			}
		}()
		c.read, c.err = p.reader()
		finished = true
	}()
	select {
	case <-ctx.Done():
	case c := <-result:
		if ctx.Err() == nil {
			if timing != nil {
				end := approval.VaultOK
				if c.panicked {
					end = approval.VaultPanic
				} else if c.err != nil {
					end = approval.VaultFailed
				}
				timing.RecordVault(time.Since(started), end)
			}
			if c.err != nil {
				return keychain.Secret{}, nil, c.err
			}
			return c.read, func() { c.read.Clear(); leave() }, nil
		}
		if c.err == nil {
			c.read.Clear()
			leave()
		}
	}
	cause := context.Cause(ctx)
	if timing != nil {
		end := approval.VaultFailed
		if cause == errPreflightVault {
			end = approval.VaultTimeout
		} else if ctx.Err() == context.DeadlineExceeded {
			end = approval.VaultCutShort
		}
		timing.RecordVault(time.Since(started), end)
	}
	if cause == errPreflightVault {
		approval.MarkReviewDeadline(ctx)
		return keychain.Secret{}, nil, approval.Refusal{Code: "credential_unavailable", Detail: "The vault did not open in time. This Mac may be busy."}
	}
	return keychain.Secret{}, nil, refusal("unavailable")
}

// reserveOpen takes one of b's places for an unfinished intake vault open. Reserve before charging quota,
// so an intake refused here spends none. While every place is taken by an open that has not returned,
// further intakes say the credential is unavailable rather than busy. Pass the release to intakeOpen, or
// call it if the intake stops before opening.
func (b *budget) reserveOpen() (func(), error) {
	select {
	case b.opens <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-b.opens }) }, nil
	default:
		return nil, approval.Refusal{Code: "credential_unavailable", Detail: "An earlier vault open has not returned."}
	}
}

// intakeOpen opens an intake credential within intakeVaultDeadline and takes over release, the place
// reserveOpen gave. The open cannot be cancelled, so it runs on its own goroutine and never holds the
// caller's intake slot. The place stays taken until the open returns. A credential is returned only if it
// arrives before both deadlines and cancellation; any other result is cleared without being used.
func intakeOpen[T any](ctx context.Context, release func(), open func() (T, error), discard func(T)) (T, error) {
	var zero T
	if ctx.Err() != nil {
		release()
		return zero, refusal("unavailable")
	}
	started := time.Now()
	vaultDeadline := started.Add(intakeVaultDeadline)
	ctx, cancel := context.WithDeadlineCause(ctx, vaultDeadline, errIntakeVault)
	defer cancel()
	deadline, _ := ctx.Deadline() // the earlier of the caller's deadline and the vault's
	timing := approval.ReviewTimingFrom(ctx)
	type credential struct {
		value    T
		err      error
		panicked bool
	}
	result := make(chan credential)
	go func() {
		var c credential
		finished := false
		defer func() {
			release()
			if !finished {
				_ = recover() // Never retain or log the panic value or stack.
				c = credential{err: refusal("credential_unavailable"), panicked: true}
			}
			if c.err != nil {
				discard(c.value)
				c.value = zero
			}
			select {
			case result <- c:
			case <-ctx.Done():
				discard(c.value)
			}
		}()
		c.value, c.err = open()
		finished = true
	}()
	select {
	case c := <-result:
		// The handoff can win just before a deadline while this goroutine resumes after it.
		if ctx.Err() == nil && time.Now().Before(deadline) {
			if timing != nil {
				end := approval.VaultOK
				if c.panicked {
					end = approval.VaultPanic
				} else if c.err != nil {
					end = approval.VaultFailed
				}
				timing.RecordVault(time.Since(started), end)
			}
			return c.value, c.err
		}
		discard(c.value)
	case <-ctx.Done():
	}
	end := intakeVaultEnd(ctx, deadline, vaultDeadline)
	if timing != nil {
		timing.RecordVault(time.Since(started), end)
	}
	if end == approval.VaultTimeout {
		return zero, approval.Refusal{Code: "credential_unavailable", Detail: "The vault did not open in time. This Mac may be busy."}
	}
	return zero, refusal("unavailable")
}

// intakeVaultEnd classifies an intake vault wait that did not hand over a credential in time. A timer can
// fire while this runs, so ctx.Err is read once: if it is still nil, the effective deadline decides;
// otherwise the cause is final.
func intakeVaultEnd(ctx context.Context, deadline, vaultDeadline time.Time) approval.VaultTiming {
	err := ctx.Err()
	switch {
	case err == nil && deadline.Equal(vaultDeadline):
		return approval.VaultTimeout
	case err == nil:
		return approval.VaultCutShort // the caller's deadline came first
	case context.Cause(ctx) == errIntakeVault:
		return approval.VaultTimeout
	case errors.Is(err, context.DeadlineExceeded):
		return approval.VaultCutShort
	default:
		return approval.VaultFailed // cancelled
	}
}

type answer struct {
	status int
	header http.Header
	body   []byte
}

// encodedProviderBody is used when the typed client must preserve opaque provider JSON bytes.
type encodedProviderBody []byte

// call's path and query are built only by the typed clients. No pagination or redirect URL from a response
// is requested. A write body has no GetBody, so the transport cannot replay it on a broken connection.
// Typed reads supply their fixed step label, separately from the request path.
func (p *provider) call(ctx context.Context, token keychain.Secret, b *budget, method, path string, query url.Values, body any, step ...string) (answer, error) {
	return p.callWithClient(ctx, p.client, token, b, method, path, query, body, step...)
}

func (p *provider) callWithClient(ctx context.Context, client *http.Client, token keychain.Secret, b *budget, method, path string, query url.Values, body any, step ...string) (answer, error) {
	var data []byte
	if encoded, ok := body.(encodedProviderBody); ok {
		data = encoded
	} else if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			return answer{}, refusal("unavailable")
		}
	}
	u := p.binding.Origin + path
	if len(query) != 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(data))
	if err != nil || ctx.Err() != nil {
		return answer{}, refusal("unavailable")
	}
	if b != nil {
		if err := b.take(p.now()); err != nil {
			return answer{}, err
		}
	}
	req.Header.Set("User-Agent", "beacon")
	if p.binding.Service == "github" {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	if body != nil {
		req.GetBody = nil
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	token.Authorize(req.Header)
	if p.binding.Service == "hubspot" {
		defer req.Header.Del("Authorization")
	}
	if len(step) == 1 {
		if timing := approval.ReviewTimingFrom(ctx); timing != nil {
			started := time.Now()
			defer func() { timing.RecordRead(step[0], time.Since(started)) }()
		}
	}
	res, err := client.Do(req)
	if err != nil {
		return answer{}, providerReadFailure(ctx)
	}
	defer res.Body.Close()
	a := answer{status: res.StatusCode, header: res.Header}
	a.body, err = io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		a.body = nil
		return a, providerReadFailure(ctx)
	}
	if len(a.body) > maxResponse {
		a.body = nil
		return a, refusal("unavailable")
	}
	return a, nil
}

// Only a request that reached the HTTP client can be named as a timed-out provider step.
func providerReadFailure(ctx context.Context) error {
	if context.Cause(ctx) == errProviderReadDeadline {
		return errProviderReadDeadline
	}
	return refusal("unavailable")
}

func (a answer) decode(out any) error {
	if a.status < 200 || a.status >= 300 || json.Unmarshal(a.body, out) != nil {
		return refusal("unavailable")
	}
	return nil
}

// stopBeforeDispatch records that no write was claimed. A journal that had already failed stays untouched.
// A sync that fails while appending this record is returned, so shutdown cannot report success without it.
func stopBeforeDispatch(j *approval.Journal, id string, at time.Time) error {
	err := j.FailUnclaimed(id, approval.Result{ConfirmedBy: "pre_dispatch", Error: "stopped"}, at)
	if errors.Is(err, approval.ErrJournalUnhealthy) {
		return approval.ErrTransition
	}
	return err
}

func (p *provider) fail(j *approval.Journal, id, by string, err error) error {
	r := approval.Refusal{Code: "unavailable"}
	_ = errors.As(err, &r)
	return j.SetResult(id, approval.Result{ConfirmedBy: by, Error: r.Code}, p.now())
}

func (p *provider) readView(ctx context.Context, j *approval.Journal, id string, action approval.Action) (approval.View, func(), bool) {
	if _, busy := p.recovering.LoadOrStore(id, struct{}{}); busy {
		return approval.View{}, nil, false
	}
	leave := func() { p.recovering.Delete(id) }
	v, _, err := j.Get(id, p.now())
	if err != nil || ctx.Err() != nil || v.Type != action || v.Status != "outcome_unknown" ||
		!p.bound(v.Frozen) {
		leave()
		return approval.View{}, nil, false
	}
	return v, leave, true
}
