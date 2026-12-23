package main

import (
	"context"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

const actTestRun = "run_01m6a6ft00e81840g2081040g3"

const actReviewOrigin = "https://beacon.fixture.ts.net" // configured in fixture settings, never contacted

func actReviewSettings(t *testing.T, dir string) approval.Origin {
	t.Helper()
	o, err := approval.ParseOrigin(actReviewOrigin, "fixture@example.test")
	must(t, err)
	must(t, localstate.Save(dir, o))
	return o
}

// actFixture serves the proposal socket over a fresh journal in a temporary state directory.
func actFixture(t *testing.T, opts actsocket.Options) (string, *approval.Journal, approval.Origin) {
	t.Helper()
	dir := previewTemp(t)
	origin := actReviewSettings(t, dir)
	return dir, actTestSocket(t, dir, opts), origin
}

// actTestSocket serves the proposal socket for an existing state directory, using its review origin.
func actTestSocket(t *testing.T, dir string, opts actsocket.Options) *approval.Journal {
	t.Helper()
	origin, err := localstate.Load(dir)
	must(t, err)
	opts.Origin = origin
	opts.Now = func() time.Time { return signalSetupTime }
	j, err := approval.OpenJournal(dir, opts.Now(), "")
	must(t, err)
	t.Cleanup(func() { must(t, j.Close()) })
	sock, err := actsocket.Listen(dir, j, opts)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- sock.Serve(ctx) }()
	t.Cleanup(func() { cancel(); must(t, <-done) })
	return j
}

func actRunParams() approval.Object {
	return approval.Object{"checkout": "repo", "prompt": "synthetic brief", "model": "fixture/model#high"}
}

func addActRun(t *testing.T, j *approval.Journal, runID string) approval.Proposal {
	t.Helper()
	p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: actRunParams()},
		approval.PeerLabel{RunID: runID}, signalSetupTime)
	must(t, err)
	return p
}

// socketStatus reads one proposal's status from the socket as the unattributed caller and projects it.
func socketStatus(t *testing.T, dir, id string) approval.Object {
	t.Helper()
	b, err := actsocket.Call(t.Context(), dir, approval.Object{"op": "action-status", "id": id}, 0)
	must(t, err)
	answer, err := approval.ParseObject(b)
	must(t, err)
	if _, refused := answer["error"].(string); refused {
		return actionRefusal(answer)
	}
	origin, err := localstate.Load(dir)
	must(t, err)
	return projectActionStatus(id, answer, origin)
}
