package actionexec

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

const (
	mergeLabelCadence  = time.Minute
	mergeLabelDeadline = 10 * time.Second
	mergeLabelVaults   = 12
	mergeLabelReads    = 30
	mergeIntakeReserve = 120 // leave the preflight budget's worth of reported upstream quota
)

// MergeLabeler has exactly one batch owner, Run. Wake neither waits nor starts work.
// Only the service constructs one; its rolling meters are independent of other reads.
type MergeLabeler struct {
	h       *mergeHandler
	journal *approval.Journal
	store   *approval.MergeLabels
	wake    chan struct{}
	vaults  *budget
	reads   *budget
	data    approval.MergeLabelSnapshot
}

func (p *Providers) NewMergeLabeler(j *approval.Journal, store *approval.MergeLabels) *MergeLabeler {
	if p == nil || p.github == nil {
		return nil
	}
	data := store.Snapshot()
	data.Entries = maps.Clone(data.Entries)
	if data.Entries == nil {
		data.Entries = make(map[string]approval.MergeLabel)
	}
	return &MergeLabeler{h: p.github, journal: j, store: store, data: data, wake: make(chan struct{}, 1),
		vaults: newBudget(mergeLabelVaults, 0), reads: newBudget(mergeLabelReads, 0)}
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
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
			if wait := mergeLabelCadence - time.Since(last); wait > 0 {
				timer.Reset(wait)
				continue
			}
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}
		last = time.Now()
		if w.batch(ctx) {
			timer.Reset(max(0, mergeLabelCadence-time.Since(last)))
		} else {
			timer.Stop()
		}
	}
}

type mergeLabelJob struct {
	id string
	m  pinnedMerge
}

func (w *MergeLabeler) batch(parent context.Context) (unfinished bool) {
	at := w.h.now()
	paused := at.Before(w.data.QuotaPauseEnd)
	var jobs []mergeLabelJob
	dirty := false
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
				dirty = true
			}
		case old.State == approval.MergeLabelReady || old.State == approval.MergeLabelMoved ||
			old.State == approval.MergeLabelFailed && old.NextAttempt.IsZero():
		case paused:
			unfinished = true
			dirty = w.pause(mergeLabelJob{p.ID, m}) || dirty
		case old.State == approval.MergeLabelUnlisted || !at.Before(old.NextAttempt):
			unfinished = true
			jobs = append(jobs, mergeLabelJob{p.ID, m})
		default:
			unfinished = true // a retry is scheduled in the future
		}
	}
	if len(jobs) != 0 && w.reads.available(at) && w.vaults.available(at) {
		w.lookupBatch(parent, jobs, &dirty)
	}
	if dirty {
		w.store.Save(&w.data, w.h.now())
	}
	return unfinished
}

func (w *MergeLabeler) lookupBatch(parent context.Context, jobs []mergeLabelJob, dirty *bool) {
	ctx, leave, ok := w.h.preflight.whileIdle(parent)
	if !ok {
		return
	}
	defer leave()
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
		*dirty = true
	}()
	if ctx.Err() != nil || w.vaults.take(w.h.now()) != nil {
		return
	}
	key, err := w.h.reader()
	defer key.Clear()
	if ctx.Err() != nil {
		return // an in-progress vault derivation cannot be cancelled
	}
	if err != nil {
		for _, j := range jobs {
			w.failed(j, approval.MergeLabelVault)
		}
		*dirty = true
		return
	}
	code = approval.MergeLabelRead
	for i, j := range jobs {
		if ctx.Err() != nil || !w.reads.available(w.h.now()) {
			return
		}
		remaining = jobs[i : i+1] // an HTTP panic counts only for the attempted job
		display, state, failure, lowQuota := w.readPull(ctx, key, j.m)
		if lowQuota {
			w.data.QuotaPauseEnd = w.h.now().Add(time.Hour)
			*dirty = true
		}
		switch {
		case ctx.Err() != nil:
			return // preemption is not a failed attempt
		case state != "":
			w.data.Entries[j.id] = approval.MergeLabel{Head: j.m.head, State: state, MergeDisplay: display}
			*dirty = true
			i++ // pause the remaining jobs, not this completed lookup
		case !lowQuota:
			w.failed(j, failure)
			*dirty = true
		}
		if lowQuota {
			for _, pending := range jobs[i:] {
				w.pause(pending)
			}
			return
		}
	}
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
	ans, err := w.h.callWithClient(ctx, w.h.labelClient, key, w.reads, http.MethodGet, m.pullPath(), nil, nil)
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
