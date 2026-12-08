package main

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/prgates"
)

func TestMCPPRStatus(t *testing.T) {
	var calls atomic.Int32
	head := strings.Repeat("a", 40)
	dir, j, _ := mcpActFixture(t, actsocket.Options{PRStatus: func(_ context.Context, target prgates.Target) (prgates.Result, error) {
		calls.Add(1)
		if target != (prgates.Target{Repo: "fixture/repo", Number: 12}) {
			t.Error("incorrect selector")
		}
		return prgates.Result{HeadSHA: head, Verdict: "waiting", Gates: prgates.Gates{
			Head: prgates.Gate{State: prgates.Pass, Reason: "head_verified"},
			CI:   prgates.Gate{State: prgates.Pending, Reason: "checks_pending"},
		}}, nil
	}})
	c := startMCPTestWithTransport(t, t.Context(), dir, func([]string) http.RoundTripper {
		t.Error("local PR status tool configured a Signal transport")
		return nil
	})
	c.send(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	list, err := approval.ParseObject([]byte(c.receive(t)))
	must(t, err)
	var found bool
	for _, raw := range list["result"].(approval.Object)["tools"].([]any) {
		tool := raw.(approval.Object)
		if tool["name"] == mcpPRStatus {
			found = true
			hints := tool["annotations"].(approval.Object)
			if hints["readOnlyHint"] != true || hints["openWorldHint"] != true {
				t.Fatal("catalog must describe a read-only GitHub request")
			}
		}
	}
	if !found {
		t.Fatal("tool missing from local discovery")
	}
	args := approval.Object{"repo": "fixture/repo", "number": 12}
	r := readMCPRules(t, c, mcpPRStatus, args)
	if r["head_sha"] != head || r["verdict"] != "waiting" || r["gates"].(approval.Object)["ci"].(approval.Object)["reason"] != "checks_pending" {
		t.Fatal(r)
	}
	for _, bad := range []approval.Object{
		{"repo": "fixture/../repo", "number": 12}, {"repo": "https://github.com/fixture/repo", "number": 12},
		{"repo": "fixture/repo", "number": -1}, {"repo": "fixture/repo", "number": "12"}, {"repo": "fixture/repo", "number": 1 << 31},
		{"repo": "fixture/repo", "number": 12, "expected_head": head},
	} {
		if r := readMCPRules(t, c, mcpPRStatus, bad); r["error"] != "invalid" {
			t.Fatalf("accepted invalid selector: %v", r)
		}
	}
	c.send(t, "["+mcpRulesRequest(t, mcpPRStatus, args)+"]")
	if r := c.receive(t); !strings.Contains(r, `-32600`) {
		t.Fatal(r)
	}
	pending, err := j.Pending(signalSetupTime)
	must(t, err)
	if len(pending) != 0 || calls.Load() != 1 {
		t.Fatal("read-only call journaled a proposal or invalid request reached the evaluator")
	}
}

func TestMCPPRStatusRefusesSupervisedPeer(t *testing.T) {
	dir, _, _ := mcpActFixture(t, actsocket.Options{
		Attribute: func(int) (string, error) { return mcpTestRun, nil },
		PRStatus: func(context.Context, prgates.Target) (prgates.Result, error) {
			t.Error("supervised request reached the GitHub status reader")
			return prgates.Result{}, nil
		},
	})
	r := callMCPAction(t.Context(), dir, mcpPRStatus, "fixture", approval.Object{"repo": "fixture/repo", "number": int64(1)})
	if r["error"] != "unavailable" {
		t.Fatal(r)
	}
}
