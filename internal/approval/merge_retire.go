package approval

import (
	"strings"
	"time"
)

const (
	MergeMergedOtherwise = "merged_otherwise"
	MergeClosed          = "closed"
)

// RetirePendingMerges consumes a verified terminal PR observation, not an
// approval or a write receipt. Neither a different head nor a retargeted base
// changes which PR ended. A read cannot retire a proposal queued after it began.
func (j *Journal) RetirePendingMerges(repo string, number int64, terminal string, started, at time.Time) error {
	if !MergeRepository(repo) || number <= 0 || !mergeRetirement(terminal) {
		return ErrTransition
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() || j.isStopping() {
		return ErrJournalUnhealthy
	}
	recordedAt := at.UnixMilli()
	for _, s := range j.active {
		if s.Type != Merge || s.Status != "pending" || s.Params["number"] != number ||
			!strings.EqualFold(text(s.Params, "repo"), repo) || s.ProposedAt.After(started) || at.Before(s.ProposedAt) || !s.retirementInLifetime(recordedAt) {
			continue
		}
		if err := j.transition(s.ID, terminal, "", at); err != nil {
			return err
		}
	}
	return nil
}

// Match replay's bounds at the precision of the timestamp we actually write.
func (p Proposal) retirementInLifetime(at int64) bool {
	return at >= p.ProposedAt.UnixMilli() && at < p.ExpiresAt.UnixMilli()
}

func mergeRetirement(kind string) bool { return kind == MergeMergedOtherwise || kind == MergeClosed }
