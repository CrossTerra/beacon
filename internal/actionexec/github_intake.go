package actionexec

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const mergeIntakeDeadline = 500 * time.Millisecond
const mergeIntakeHourly = 12
const mergeIntakeReserve = 120 // leave the preflight budget's worth of reported upstream quota

type mergeIntake struct {
	repos map[string]bool // immutable after startup
	reads *budget
	retry time.Time
}

func (p *Providers) MergeIntake() func(context.Context, approval.Request) approval.MergeDisplay {
	if p == nil || p.github == nil {
		return nil
	}
	return p.github.display
}

func (h *mergeHandler) display(parent context.Context, r approval.Request) approval.MergeDisplay {
	if r.Type != approval.Merge {
		return approval.MergeDisplay{}
	}
	m, err := pinMerge(r.Params)
	if err != nil || parent.Err() != nil {
		return approval.MergeDisplay{}
	}
	if len(h.intake.repos) != 0 && !h.intake.repos[strings.ToLower(m.repo)] {
		return approval.MergeDisplay{}
	}
	leave, err := h.intake.reads.enter()
	if err != nil {
		return approval.MergeDisplay{}
	}
	ctx, cancel := context.WithTimeout(parent, mergeIntakeDeadline)
	defer cancel()
	result := make(chan approval.MergeDisplay, 1)
	// Vault reads are not cancellable. Retain the single intake slot until they return,
	// but never hold up the socket after its deadline, nor queue up more vault reads.
	go func() {
		label := h.readDisplay(ctx, m)
		leave()
		result <- label
	}()
	select {
	case <-ctx.Done():
		return approval.MergeDisplay{}
	case label := <-result:
		if ctx.Err() != nil {
			return approval.MergeDisplay{}
		}
		return label
	}
}

func (h *mergeHandler) readDisplay(ctx context.Context, m pinnedMerge) approval.MergeDisplay {
	// Only the single intake worker owns retry; no preflight/final/recovery state is used.
	if h.now().Before(h.intake.retry) {
		return approval.MergeDisplay{}
	}
	key, err := h.reader()
	if err != nil {
		return approval.MergeDisplay{}
	}
	defer key.Clear()
	// call checks the context before charging the budget; opening the vault may have used the whole deadline.
	ans, err := h.call(ctx, key, h.intake.reads, http.MethodGet, m.pullPath(), nil, nil)
	remaining, quotaErr := strconv.Atoi(ans.header.Get("X-RateLimit-Remaining"))
	if quotaErr == nil && remaining < mergeIntakeReserve || ans.status == http.StatusTooManyRequests ||
		ans.status == http.StatusForbidden && ans.header.Get("Retry-After") != "" {
		h.intake.retry = h.now().Add(time.Hour)
	}
	var pull struct {
		Number int64
		Title  string
		User   struct{ Login string }
		Base   struct {
			Repo struct {
				FullName string `json:"full_name"`
			}
		}
	}
	if err != nil || ans.decode(&pull) != nil || pull.Number != m.number || !strings.EqualFold(pull.Base.Repo.FullName, m.repo) {
		return approval.MergeDisplay{}
	}
	return (approval.MergeDisplay{Title: pull.Title, Author: pull.User.Login}).Clean()
}
