package review

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestWriteTokenBugbotGateIsShown(t *testing.T) {
	s, j := site(t, false, nil)
	add := func() (approval.Proposal, approval.Frozen) {
		t.Helper()
		p, err := j.Add(approval.Request{Type: approval.Merge, Agent: "bosun", Reason: "fixture", Params: approval.Object{
			"repo": "CrossTerra/signal", "number": int64(140), "base": "main", "head": strings.Repeat("a", 40), "method": "squash", "when_ready": true,
		}}, approval.PeerLabel{}, start)
		must(t, err)
		f, err := approval.Resolved{Binding: approval.Binding{Origin: "https://api.github.com", Account: "github:user:123",
			Destination: approval.Object{"repository_id": int64(456), "pr": int64(140), "base": "main"}},
			MergeEvidence: approval.MergeEvidenceWriteTokenCheckRuns}.Freeze(p, "")
		must(t, err)
		must(t, j.ApproveAll([]approval.Frozen{f}, []byte("credential"), nil, start))
		return p, f
	}
	gates := approval.MergeGates{"head_verified", "checks_passed_or_skipped", "no_changes_requested", "bugbot_check_pending", "no_unresolved_bugbot_threads", "clean"}
	waiting, wf := add()
	must(t, j.ObserveMerge(waiting.ID, wf.Version, gates, "", start.Add(time.Second)))
	stopped, sf := add()
	gates[3] = "bugbot_check_not_successful"
	must(t, j.ObserveMerge(stopped.ID, sf.Version, gates, approval.BugbotNotSuccessful, start.Add(time.Second)))

	cookie := signIn(t, s)
	get := func(id string) string {
		t.Helper()
		r := s.request("GET", "/p/"+id, nil)
		r.AddCookie(cookie)
		w := request(s, r)
		expectStatus(t, w, http.StatusOK)
		return w.Body.String()
	}
	page := get(waiting.ID)
	for _, want := range []string{"write_token_check_runs", "with the write token", "bugbot_pending"} {
		if !strings.Contains(page, want) {
			t.Fatalf("waiting detail missing %q", want)
		}
	}
	page = get(stopped.ID)
	if !strings.Contains(page, "write_token_check_runs") || !strings.Contains(page, "bugbot_not_successful") || strings.Contains(page, "bugbot_pending") {
		t.Fatal("stopped detail did not show the fixed reason")
	}

	v, _, err := j.Get(waiting.ID, start)
	must(t, err)
	v.Status = "needs_reapproval"
	row := actionRow(v, approval.IncomingItem{ID: v.ID, Merge: &approval.IncomingMerge{Repo: "CrossTerra/signal", Base: "main", Number: 140}}, start)
	if !strings.Contains(row.Meta, "Bugbot checked with the write token") {
		t.Fatalf("Needs you row did not name the deferred gate: %s", row.Meta)
	}
}
