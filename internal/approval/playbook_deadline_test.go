//go:build goexperiment.synctest

package approval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

type playbookTransport func(*http.Request) (*http.Response, error)

func (f playbookTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPlaybookDraftReadBudgetAndPartialResults(t *testing.T) {
	ids := make([]string, PlaybookBatchMax)
	fixtures := make(map[string]string, len(ids))
	for i := range ids {
		id := fmt.Sprintf("evt_01m0000000e00800000000%04d", i)
		ids[i] = id
		item := Object{"title": id}
		diff := Object{"before": nil, "after": item}
		change := Object{"op": "set", "item": item, "why": "fixture", "evidence": []any{Object{"object": "fixture"}}, "outside_derived": false}
		hash, err := digest(Object{"subject": PlaybookSubject(PlaybookOrg), "proposal": id, "change": change, "diff": diff})
		must(t, err)
		b, err := json.Marshal(Object{"id": id, "scope": PlaybookOrg, "proposer": playbookPerson, "change": change, "diff": diff, "proposal_sha256": hash})
		must(t, err)
		fixtures[id] = string(b)
	}
	synctest.Run(func() {
		var active, peak atomic.Int32
		client := &SignalPlaybook{origin: "http://fixture.invalid", authorize: egresstest.ApprovalApp, client: &http.Client{
			Transport: egresstest.SignalTransport(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), playbookTransport(func(r *http.Request) (*http.Response, error) {
				n := active.Add(1)
				defer active.Add(-1)
				for last := peak.Load(); n > last && !peak.CompareAndSwap(last, n); last = peak.Load() {
				}
				select {
				case <-time.After(2 * time.Second):
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(fixtures[r.URL.Query().Get("proposal")]))}, nil
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
			})),
		}}
		slots := make(chan struct{}, 2)
		// Two batches share the same two network slots. Both finish in 50s of
		// fake time, rather than one 100s serial batch or four ongoing reads.
		done := make(chan error, 1)
		go func() {
			_, err := client.Drafts(context.Background(), PlaybookOrg, ids[:10], slots)
			done <- err
		}()
		drafts, err := client.Drafts(context.Background(), PlaybookOrg, ids[10:], slots)
		must(t, err)
		must(t, <-done)
		if peak.Load() != 2 || len(drafts) != 40 {
			t.Fatalf("peak=%d, second batch loaded %d", peak.Load(), len(drafts))
		}
		drafts, err = client.Drafts(context.Background(), PlaybookOrg, ids, slots)
		must(t, err)
		if len(drafts) != PlaybookBatchMax {
			t.Fatalf("full batch loaded %d", len(drafts))
		}
		for i, draft := range drafts {
			if draft.ID != ids[i] {
				t.Fatalf("draft %d is out of order", i)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		drafts, err = client.Drafts(ctx, PlaybookOrg, ids, slots)
		if !errors.Is(err, context.DeadlineExceeded) || len(drafts) != 2 || active.Load() != 0 {
			t.Fatalf("partial batch loaded %d, active=%d, err=%v", len(drafts), active.Load(), err)
		}
	})
}
