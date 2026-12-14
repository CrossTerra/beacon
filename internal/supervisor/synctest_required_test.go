//go:build !goexperiment.synctest

package supervisor

import (
	"os"
	"testing"
)

func TestSynctestRequired(t *testing.T) {
	if os.Getenv("BEACON_REQUIRE_SYNCTEST") == "1" {
		t.Fatal("fake-time drain tests were not compiled; enable GOEXPERIMENT=synctest or migrate to stable testing/synctest")
	}
}
