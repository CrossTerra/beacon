//go:build !goexperiment.synctest

package approvalserve

import (
	"os"
	"testing"
)

func TestSynctestRequired(t *testing.T) {
	if os.Getenv("BEACON_REQUIRE_SYNCTEST") == "1" {
		t.Fatal("fake-time dispatch tests were not compiled; enable GOEXPERIMENT=synctest or migrate to stable testing/synctest")
	}
}
