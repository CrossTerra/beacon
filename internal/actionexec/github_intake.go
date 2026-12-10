package actionexec

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

const (
	mergeLabelCadence  = time.Minute
	mergeLabelBatchMax = time.Minute
	mergeLabelDeadline = 10 * time.Second
	mergeIntakeReserve = 120 // leave the preflight budget's worth of reported upstream quota
)

// MergeLabeler has exactly one batch owner, Run. Wake neither waits nor starts work.
// Only the service constructs one; its rolling meters are independent of other reads.
type MergeLabeler struct {
	h          *mergeHandler
	journal    *approval.Journal
	save       func(*approval.MergeLabelSnapshot, time.Time) bool
	wake       chan struct{}
	foreground []*budget
	data       approval.MergeLabelSnapshot
	dirty      bool
}

func (p *Providers) NewMergeLabeler(j *approval.Journal, store *approval.MergeLabels) *MergeLabeler {
	if p == nil || p.github == nil || p.githubSetupOnly {
		return nil
	}
	data := store.Snapshot()
	data.Entries = maps.Clone(data.Entries)
	data.VaultOpens = slices.Clone(data.VaultOpens)
	data.GitHubReads = slices.Clone(data.GitHubReads)
	if data.Entries == nil {
		data.Entries = make(map[string]approval.MergeLabel)
	}
	foreground := []*budget{p.github.preflight, p.github.final, p.github.recovery}
	if p.slack != nil {
		foreground = append(foreground, p.slack.final, p.slack.recovery) // preflight is shared
	}
	return &MergeLabeler{h: p.github, journal: j, save: store.Save, data: data, wake: make(chan struct{}, 1), foreground: foreground}
}

func (w *MergeLabeler) Wake() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *MergeLabeler) Run(ctx context.Context) {
	// Cadence uses monotonic time. After a start, coalesce all wake-ups for a
	// minute. Without a new proposal or unfinished work, stay asleep.
	timer := time.NewTimer(0) // startup pass
	defer timer.Stop()
	w.run(ctx, time.Now, timer.C, func(d time.Duration) { timer.Reset(d) }, func() { timer.Stop() })
}

func (w *MergeLabeler) run(ctx context.Context, now func() time.Time, tick <-chan time.Time, reset func(time.Duration), stop func()) {
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
		case <-tick:
		}
		if ctx.Err() != nil {
			return
		}
		at := now()
		if wait := mergeLabelCadence - at.Sub(last); wait > 0 {
			reset(wait)
			continue
		}
		last = at
		if w.batch(ctx) {
			reset(max(0, mergeLabelCadence-now().Sub(last)))
		} else {
			stop()
		}
	}
}

type mergeLabelJob struct {
	id string
	m  pinnedMerge
}

func (w *MergeLabeler) batch(parent context.Context) (unfinished bool) {
	// Also catch panics in display projection and sidecar writes. Never log the
	// panic value; any token is cleared by the inner defer before this runs.
	defer func() {
		if recover() != nil {
			unfinished = true
		}
	}()
	deadline := time.Now().Add(mergeLabelBatchMax)
	at := w.h.now()
	paused := at.Before(w.data.QuotaPauseEnd)
	var jobs []mergeLabelJob
	for _, p := range w.journal.MergeLabelCandidates(at) {
		m, err := pinMerge(p.Params)
		if err != nil {
			continue
		}
		old := w.data.Entries[p.ID]
		switch {
		case len(w.h.labelRepos) != 0 && !w.h.labelRepos[strings.ToLower(m.repo)]:
			if old.State != approval.MergeLabelUnlisted {
				w.data.Entries[p.ID] = approval.MergeLabel{Head: m.head, State: approval.MergeLabelUnlisted}
				w.dirty = true
			}
		case old.State == approval.MergeLabelReady || old.State == approval.MergeLabelMoved ||
			old.State == approval.MergeLabelFailed && old.NextAttempt.IsZero():
		case paused:
			unfinished = true
			w.dirty = w.pause(mergeLabelJob{p.ID, m}) || w.dirty
		case old.State == approval.MergeLabelUnlisted || !at.Before(old.NextAttempt):
			unfinished = true
			jobs = append(jobs, mergeLabelJob{p.ID, m})
		default:
			unfinished = true // a retry is scheduled in the future
		}
	}
	if len(jobs) != 0 {
		w.lookupUntil(parent, jobs, deadline)
	}
	if w.dirty {
		w.dirty = !w.save(&w.data, w.h.now())
	}
	return unfinished || w.dirty
}

func (w *MergeLabeler) lookupUntil(parent context.Context, jobs []mergeLabelJob, deadline time.Time) {
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	for _, meter := range w.foreground {
		next, leave, ok := meter.whileIdle(ctx)
		if !ok {
			return
		}
		defer leave()
		ctx = next
	}
	at := w.h.now()
	w.data.VaultOpens = trimLabelCharges(w.data.VaultOpens, at)
	w.data.GitHubReads = trimLabelCharges(w.data.GitHubReads, at)
	n := min(len(jobs), approval.MergeLabelReadsPerHour-len(w.data.GitHubReads))
	if ctx.Err() != nil || n <= 0 || len(w.data.VaultOpens) >= approval.MergeLabelVaultsPerHour {
		return
	}
	jobs = jobs[:n]
	// Reserve through the latest possible start of any of this batch's I/O.
	// A crash cannot refund a started request. Normally replace reservations
	// with actual start times (and refund unused ones) after clearing the token.
	vaults, reads := w.data.VaultOpens, w.data.GitHubReads
	reserveUntil := at.Add(mergeLabelBatchMax)
	w.data.VaultOpens = append(slices.Clone(vaults), reserveUntil)
	w.data.GitHubReads = slices.Clone(reads)
	for range jobs {
		w.data.GitHubReads = append(w.data.GitHubReads, reserveUntil)
	}
	if !w.save(&w.data, at) {
		w.data.VaultOpens, w.data.GitHubReads = vaults, reads
		return // no durable charge, no provider I/O
	}
	defer func() {
		w.data.VaultOpens, w.data.GitHubReads = vaults, reads
		w.dirty = true
	}()
	remaining := jobs
	code := approval.MergeLabelVault
	// An optional lookup panic must neither take down approvals nor log
	// provider data. Clear the credential first, then record a fixed failure.
	defer func() {
		if recover() == nil || ctx.Err() != nil {
			return
		}
		for _, j := range remaining {
			w.failed(j, code)
		}
		w.dirty = true
	}()
	if ctx.Err() != nil {
		return
	}
	vaults = append(vaults, w.h.now())
	key, err := w.h.reader()
	defer key.Clear()
	if ctx.Err() != nil {
		return // an in-progress vault derivation cannot be cancelled
	}
	if err != nil {
		for _, j := range jobs {
			w.failed(j, approval.MergeLabelVault)
		}
		w.dirty = true
		return
	}
	code = approval.MergeLabelRead
	for i, j := range jobs {
		if ctx.Err() != nil {
			return
		}
		remaining = jobs[i : i+1] // an HTTP panic counts only for the attempted job
		reads = append(reads, w.h.now())
		display, state, failure, lowQuota := w.readPull(ctx, key, j.m)
		if lowQuota {
			w.data.QuotaPauseEnd = w.h.now().Add(time.Hour)
			w.dirty = true
		}
		switch {
		case ctx.Err() != nil:
			return // preemption is not a failed attempt
		case state != "":
			w.data.Entries[j.id] = approval.MergeLabel{Head: j.m.head, State: state, MergeDisplay: display}
			w.dirty = true
			i++ // pause the remaining jobs, not this completed lookup
		case !lowQuota:
			w.failed(j, failure)
			w.dirty = true
		}
		if lowQuota {
			for _, pending := range jobs[i:] {
				w.pause(pending)
			}
			return
		}
	}
}

func trimLabelCharges(charges []time.Time, at time.Time) []time.Time {
	return slices.DeleteFunc(charges, func(t time.Time) bool { return at.Sub(t) >= time.Hour })
}

func (w *MergeLabeler) pause(j mergeLabelJob) bool {
	old := w.data.Entries[j.id]
	next := old
	next.Head, next.State = j.m.head, approval.MergeLabelPaused
	next.NextAttempt = w.data.QuotaPauseEnd
	w.data.Entries[j.id] = next
	return old != next
}

var mergeLabelBackoff = [...]time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute}

func (w *MergeLabeler) failed(j mergeLabelJob, code approval.MergeLabelCode) {
	attempt := w.data.Entries[j.id].Attempts + 1
	l := approval.MergeLabel{Head: j.m.head, State: approval.MergeLabelFailed, Failure: code, Attempts: attempt}
	if attempt <= len(mergeLabelBackoff) {
		l.NextAttempt = w.h.now().Add(mergeLabelBackoff[attempt-1])
	}
	w.data.Entries[j.id] = l
}

func (w *MergeLabeler) readPull(parent context.Context, key keychain.Secret, m pinnedMerge) (approval.MergeDisplay, approval.MergeLabelState, approval.MergeLabelCode, bool) {
	ctx, cancel := context.WithTimeout(parent, mergeLabelDeadline)
	defer cancel()
	ans, err := w.h.callWithClient(ctx, w.h.labelClient, key, nil, http.MethodGet, m.pullPath(), nil, nil)
	paused := mergeLabelLowQuota(ans)
	var pull struct {
		Number int64
		Title  string
		User   struct{ Login string }
		Base   struct {
			Ref  string
			Repo struct {
				FullName string `json:"full_name"`
			}
		}
		Head struct{ SHA string }
	}
	switch {
	case err != nil || ans.decode(&pull) != nil:
		return approval.MergeDisplay{}, "", approval.MergeLabelRead, paused
	case pull.Number != m.number || !approval.MergeRepository(pull.Base.Repo.FullName) ||
		!strings.EqualFold(pull.Base.Repo.FullName, m.repo) || pull.Base.Ref != m.base || pull.Head.SHA != m.head:
		return approval.MergeDisplay{}, approval.MergeLabelMoved, "", paused
	}
	// Never persist the credential even if a provider echoes it in a field.
	text := func(s string) string { return string(key.Redact([]byte(s))) }
	display := (approval.MergeDisplay{Title: text(pull.Title), Author: text(pull.User.Login)}).Clean()
	display = (approval.MergeDisplay{Title: text(display.Title), Author: text(display.Author)}).Clean()
	if display.Title == "" {
		return approval.MergeDisplay{}, "", approval.MergeLabelEmpty, paused
	}
	return display, approval.MergeLabelReady, "", paused
}

func mergeLabelLowQuota(a answer) bool {
	remaining, err := strconv.Atoi(a.header.Get("X-RateLimit-Remaining"))
	if err == nil && remaining < mergeIntakeReserve || a.status == http.StatusTooManyRequests {
		return true
	}
	if a.status != http.StatusForbidden {
		return false
	}
	if a.header.Get("Retry-After") != "" {
		return true
	}
	var body struct{ Message string }
	if json.Unmarshal(a.body, &body) != nil {
		return false
	}
	message := strings.ToLower(body.Message)
	return strings.Contains(message, "secondary rate limit") || strings.Contains(message, "rate limit exceeded")
}
