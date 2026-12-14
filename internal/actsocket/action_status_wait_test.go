//go:build goexperiment.synctest

package actsocket

import (
	"context"
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestActionStatusBatchWaitsFullDeadline(t *testing.T) {
	synctest.Run(func() {
		dir := testDir(t)
		at := time.Now()
		j, err := approval.OpenJournal(dir, at, "")
		check(t, err)
		defer func() { check(t, j.Close()) }()
		s := &Server{journal: j, opts: Options{Origin: origin(t, approval.LocalOrigin, ""), Now: func() time.Time { return at }},
			limits: socketLimits, waits: make(chan struct{}, 1)}
		p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: object{
			"checkout": "repo", "model": "fixture/model", "prompt": "private prompt",
		}}, approval.PeerLabel{}, at)
		check(t, err)
		other, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: object{
			"checkout": "repo", "model": "fixture/model", "prompt": "private prompt",
		}}, approval.PeerLabel{RunID: runA}, at)
		check(t, err)
		chunks := make(chan []byte)
		frames := &stream{chunks: chunks, limit: FrameMax}
		done := make(chan object, 1)
		start := time.Now()
		go func() {
			answer, _ := s.waitMany(context.Background(), frames, approval.PeerLabel{}, statusBatch(40, statusEntry(other.ID, 0), statusEntry(p.ID, p.Version)))
			done <- answer
		}()
		synctest.Wait()
		if len(s.waits) != 1 {
			t.Fatal("the batch did not take one wait slot")
		}
		// An unrelated journal change wakes the wait but does not end it.
		_, err = j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: object{
			"checkout": "repo", "model": "fixture/model", "prompt": "private prompt",
		}}, approval.PeerLabel{}, at)
		check(t, err)
		time.Sleep(40*time.Second - time.Nanosecond)
		synctest.Wait()
		select {
		case answer := <-done:
			t.Fatalf("returned before the deadline: %v", answer)
		default:
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		answer := <-done
		if elapsed := time.Since(start); elapsed != 40*time.Second {
			t.Fatalf("waited %s", elapsed)
		}
		r, _, err := s.readActionStatus(p.ID, approval.PeerLabel{})
		check(t, err)
		wire := func(o object) object {
			b, err := json.Marshal(o)
			check(t, err)
			out, err := approval.ParseObject(b)
			check(t, err)
			return out
		}
		wantEntries(t, wire(answer), failure("not_found"), wire(s.projectActionStatus(r)))
		if len(s.waits) != 0 {
			t.Fatal("the wait slot was not released")
		}
	})
}
