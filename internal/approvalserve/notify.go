package approvalserve

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const noticeInterval = time.Minute
const endingSoon = 10 * time.Minute
const reviewNoticeHint = "Open Beacon's Needs you list (beacon status --review)."

func noticeLoop(ctx context.Context, send func(context.Context, string), j *approval.Journal, now func() time.Time, warn bool) error {
	var lastEnd, warned int64
	var next time.Time
	var waiting map[string]bool // IDs whose arrival is still unannounced
	ended := false
	for ctx.Err() == nil {
		at := now()
		snapshot, changes, err := j.Attention(at)
		if err != nil {
			return err
		}
		pending := make(map[string]bool)
		newWaiting := false
		for _, p := range snapshot.Pending {
			if p.Passkey {
				dirty, seen := waiting[p.ID]
				pending[p.ID] = dirty || !seen
				newWaiting = newWaiting || pending[p.ID]
			}
		}
		if snapshot.Window.Open || len(pending) == 0 {
			ended = false
		} else if waiting != nil && snapshot.LastEnd.Seq > lastEnd && snapshot.LastEnd.End != approval.WindowReplaced {
			ended = true
		}
		lastEnd = max(lastEnd, snapshot.LastEnd.Seq)
		waiting = pending

		var delay time.Duration
		soon := false
		if warn && snapshot.WindowUses > 0 && snapshot.WindowSeq != warned {
			expiry := (approval.WindowGrant{NotAfter: snapshot.Window.NotAfter}).Expiry()
			left := expiry.Sub(at)
			soon = left > 0 && left <= endingSoon
			if left > endingSoon {
				// Recheck wall time in case the machine sleeps or the clock moves.
				delay = min(left-endingSoon, time.Minute)
			}
		}
		if newWaiting || ended || soon {
			if wait := time.Until(next); wait <= 0 {
				var messages []string
				if ended {
					messages = append(messages, "Approve-all ended.")
				}
				if soon {
					messages = append(messages, "Approve-all ends within 10 minutes.")
					warned = snapshot.WindowSeq
				}
				if len(waiting) != 0 {
					messages = append(messages, noticeText(snapshot.Pending))
				}
				messages = append(messages, reviewNoticeHint)
				for id := range waiting {
					waiting[id] = false
				}
				ended = false
				send(ctx, strings.Join(messages, " "))
				next = time.Now().Add(noticeInterval)
				continue // the desktop command may have taken time; sample again
			} else if delay == 0 || wait < delay {
				delay = wait
			}
		}
		var timer *time.Timer
		var wake <-chan time.Time
		if delay > 0 {
			timer = time.NewTimer(delay)
			wake = timer.C
		}
		select {
		case <-ctx.Done():
		case <-changes:
		case <-wake:
		}
		if timer != nil {
			timer.Stop()
		}
	}
	return nil
}

func sendNotice(ctx context.Context, send func(context.Context, string), message string) {
	attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	send(attempt, message)
}

func noticeText(pending []approval.PendingReview) string {
	counts := map[approval.Action]int{}
	total := 0
	for _, p := range pending {
		if p.Passkey {
			counts[p.Type]++
			total++
		}
	}
	var words []string
	for _, kind := range []approval.Action{approval.Merge, approval.PRCreate, approval.Post, approval.Run, approval.GmailSend, approval.Rules, approval.CommandPermit} {
		if n := counts[kind]; n != 0 {
			words = append(words, fmt.Sprintf("%d %s", n, kind))
		}
	}
	if total == 1 {
		return fmt.Sprintf("1 proposal waiting on your passkey (%s).", strings.Join(words, ", "))
	}
	return fmt.Sprintf("%d proposals waiting on your passkey (%s).", total, strings.Join(words, ", "))
}
