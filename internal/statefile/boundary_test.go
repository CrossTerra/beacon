package statefile

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// The collector's packages must not import approval code, so phase 21 can delete it (DEC-128). Packages that
// are removed with the approval code are listed in approvalSide; the remaining exceptions name the slice that
// ends them.
func TestCollectorPackagesImportNoApprovalCode(t *testing.T) {
	const module = "github.com/CrossTerra/beacon/"
	approvalSide := []string{
		"internal/actionexec", "internal/actsocket", "internal/approval", "internal/approvalserve",
		"internal/commandgate", "internal/cutover", "internal/notice", "internal/opencodeserver",
		"internal/prgates", "internal/review", "internal/spike",
	}
	exceptions := map[string][]string{
		"internal/localstate": {"internal/approval"}, // CheckJournalID; slice 2 replaces it with the installation ID
		"internal/supervisor": {"internal/approval"}, // agent runs; slice 4
		"internal/passkey":    {"internal/approval"}, // enrollment in the journal; slices 4a and 8
	}
	out, err := exec.Command("go", "list", "-f", `{{.ImportPath}} {{join .Imports " "}}`, module+"internal/...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	checked := 0
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		pkg := strings.TrimPrefix(fields[0], module)
		if slices.Contains(approvalSide, pkg) {
			continue
		}
		checked++
		for _, imp := range fields[1:] {
			imp = strings.TrimPrefix(imp, module)
			if slices.Contains(approvalSide, imp) && !slices.Contains(exceptions[pkg], imp) {
				t.Errorf("%s imports %s", pkg, imp)
			}
		}
	}
	if checked < 20 {
		t.Fatalf("checked only %d packages", checked)
	}
}
