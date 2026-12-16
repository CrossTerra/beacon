package approvalserve

import (
	"os"
	"path/filepath"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/review"
)

// beaconExecutable is this service's own executable, which the gate and beacon mcp run inside OpenCode
// processes Beacon starts (DEC-112). Empty if it cannot be resolved.
func beaconExecutable() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if !filepath.IsAbs(exe) {
		return ""
	}
	return exe
}

func workLoopView(s actionexec.WorkLoopStatus) review.WorkLoopView {
	return review.WorkLoopView{Checkout: s.Settings.Checkout, Model: s.Settings.Model, Agent: s.Settings.Agent,
		Wake: s.Settings.Wake(), State: s.State, Proposal: s.Proposal, Session: s.Session, Started: s.Started, Cost: s.Cost,
		Problem: s.Problem, Entries: s.Entries}
}
