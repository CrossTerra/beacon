package approval

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

func allCapabilities(t *testing.T) SignalCapabilities {
	t.Helper()
	c, err := parseSignalCapabilities([]byte(egresstest.CapabilitiesReply(t)))
	must(t, err)
	return c
}

func TestRecordCapabilityRefusalPreservesExactPendingHead(t *testing.T) {
	j, records := fixtureJournal(t, false)
	s := signalFake(t)
	caps := allCapabilities(t)
	full := caps.Names
	caps.Names = []string{}
	ctx := (CapabilityPolicy{Gate: func() SignalCapabilities { return caps }}).Context(t.Context())
	got, err := j.Drain(ctx, who, s.transport)
	must(t, err)
	if got != (DrainResult{Unavailable: MissingCapability("app_records").Error(), Retry: true, RetryAfter: time.Hour}) {
		t.Fatalf("missing record capability: %+v", got)
	}
	s.mu.Lock()
	n := len(s.posted)
	s.mu.Unlock()
	if n != 0 || j.DeliveryStatus().Waiting != int64(len(records)) || j.DeliveryStatus().Stopped != "" {
		t.Fatal("refusal delivered, dropped or permanently stopped the head")
	}
	// No manual ResumeDelivery call: even after restart the retryable head
	// must flush automatically when its capability appears.
	dir := j.dir
	must(t, j.Close())
	j = open(t, dir, t0)
	if j.DeliveryStatus().Stopped != "" || j.DeliveryStatus().Waiting != int64(len(records)) {
		t.Fatal("capability deferral replayed as a stopped or lost head")
	}
	caps.Names = full
	got, err = j.Drain(ctx, who, s.transport)
	must(t, err)
	if got.Sent != len(records) {
		t.Fatalf("restored support did not resume: %+v", got)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, expected := range records {
		b, err := Canonical(expected)
		must(t, err)
		if !bytes.Equal(b, s.posted[i]) {
			t.Fatalf("record %d changed bytes", i)
		}
	}
}

func TestQuestionCapabilityDoesNotSelectLegacyFallbackOn404(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	var inbox, fallback, reports atomic.Int32
	es := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == openQuestionsPath {
			inbox.Add(1)
			http.NotFound(w, r)
			return
		}
		fallback.Add(1)
		fmt.Fprintf(w, `{"person":{"id":%q},"questions":[]}`, person)
	}), "questions", "question_legacy_fallback")
	defer es.Close()
	caps := allCapabilities(t)
	policy := CapabilityPolicy{Gate: func() SignalCapabilities { return caps }, NotFound: func(feature string) {
		if feature != "questions" {
			t.Errorf("unexpected report: %q", feature)
		}
		reports.Add(1)
	}}
	if _, err := ReadOpenQuestions(policy.Context(t.Context()), es.URL, person, egresstest.ApprovalApp); err == nil || reports.Load() != 1 || inbox.Load() != 1 || fallback.Load() != 0 {
		t.Fatal("advertised inbox 404 used legacy fallback or did not report failure")
	}
	if _, err := ReadOpenQuestions(t.Context(), es.URL, person, egresstest.ApprovalApp); err != nil || inbox.Load() != 2 || fallback.Load() != 1 {
		t.Fatalf("unknown list did not preserve the old fallback: %v", err)
	}
}

func TestClaimCapabilitiesBlockAnswerBatchRestoreAndOwners(t *testing.T) {
	const person = "act_01m6a6ft00e40r2081040g2081"
	const event = "evt_01m0000000e008000000000001"
	digest := "sha256:" + strings.Repeat("a", 64)
	var posts atomic.Int32
	es := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		posts.Add(1)
		w.WriteHeader(http.StatusCreated)
	}), "question_answer", "playbook_batch", "playbook_restore", "playbook_owners")
	defer es.Close()
	client, err := NewSignalPlaybook(es.URL, person, egresstest.ApprovalApp)
	must(t, err)
	defer client.Close()
	q, _, err := FreezeQuestionAnswer(OpenQuestion{ID: event, Answerable: true, Prompts: []questionPrompt{{Header: "Fixture", Question: "What?"}}}, []QuestionSelection{{Custom: "Fixture answer"}})
	must(t, err)
	batch := FrozenPlaybookBatch{scope: PlaybookOrg, hash: digest, refs: []PlaybookRef{{ID: event, Hash: digest}}}
	restore := FrozenPlaybookChange{scope: PlaybookOrg, hash: digest, kind: playbookRestoreType, metadata: Object{"op": "restore", "base": event, "target": nil}}
	owners := FrozenPlaybookChange{scope: PlaybookOrg, hash: digest, kind: playbookOwnerType(PlaybookOrg), metadata: Object{"base": event, "owners": []string{person}}}
	full := allCapabilities(t)
	for _, tc := range []struct {
		name string
		send func(CapabilityPolicy, []byte) bool
	}{
		{"questions.answer", func(p CapabilityPolicy, credential []byte) bool {
			return PostQuestionAnswer(p.Context(t.Context()), es.URL, egresstest.ApprovalApp, q, credential, t0) == QuestionAnswered
		}},
		{"playbook.batch", func(p CapabilityPolicy, credential []byte) bool {
			return client.Confirm(p.Context(t.Context()), batch, credential, t0) == PlaybookPublished
		}},
		{"playbook.restore", func(p CapabilityPolicy, credential []byte) bool {
			return client.ConfirmChange(p.Context(t.Context()), restore, credential, t0).Result == PlaybookPublished
		}},
		{"playbook.owners", func(p CapabilityPolicy, credential []byte) bool {
			return client.ConfirmChange(p.Context(t.Context()), owners, credential, t0).Result == PlaybookPublished
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := posts.Load()
			caps, err := parseSignalCapabilities([]byte(egresstest.CapabilitiesReply(t, tc.name)))
			must(t, err)
			policy := CapabilityPolicy{Gate: func() SignalCapabilities { return caps }}
			switch tc.name {
			case "playbook.restore":
				_, err := client.RestoreReview(policy.Context(t.Context()), PlaybookOrg, 1, event, "", t0, true)
				if err != MissingCapability(tc.name) {
					t.Fatalf("restore did not stop before reading: %v", err)
				}
			case "playbook.owners":
				_, err := client.OwnerReview(policy.Context(t.Context()), PlaybookOrg, "add", person, event, t0, true)
				if err != MissingCapability(tc.name) {
					t.Fatalf("owner review did not stop before reading: %v", err)
				}
			}
			credential := []byte("fixture checked credential")
			if tc.send(policy, credential) || posts.Load() != before {
				t.Fatal("claim escaped after capability withdrawal")
			}
			caps = full
			if tc.send(policy, nil) || posts.Load() != before {
				t.Fatal("advertisement substituted for assertion evidence")
			}
			if !tc.send(policy, credential) || posts.Load() != before+1 {
				t.Fatal("supported claim was not sent once")
			}
		})
	}
}
