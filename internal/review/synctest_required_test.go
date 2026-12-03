//go:build !goexperiment.synctest

package review

import (
	"os"
	"testing"
)

func TestSynctestRequired(t *testing.T) {
	if os.Getenv("BEACON_REQUIRE_SYNCTEST") == "1" {
		t.Fatal("fake-time Google settings tests were not compiled; enable GOEXPERIMENT=synctest or migrate to stable testing/synctest")
	}
}
