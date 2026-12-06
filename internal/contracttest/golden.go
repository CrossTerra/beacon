// Package contracttest provides fixture helpers for Beacon's offline contract tests.
package contracttest

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"testing"
)

var Update = flag.Bool("update-contracts", false, "regenerate public contract outputs")

func encode(value any) ([]byte, error) {
	b, err := json.MarshalIndent(value, "", "  ")
	return append(b, '\n'), err
}

func Write(t testing.TB, path string, value any) {
	t.Helper()
	b, err := encode(value)
	if err == nil {
		err = os.WriteFile(path, b, 0644)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func Check(t testing.TB, path string, value any) {
	t.Helper()
	if *Update {
		Write(t, path, value)
		return
	}
	want, err := os.ReadFile(path)
	if err == nil {
		err = Compare(want, value)
	}
	if err != nil {
		t.Fatalf("%s: %v (see contracts/README.md)", path, err)
	}
}

func Compare(want []byte, value any) error {
	b, err := encode(value)
	if err != nil {
		return err
	}
	if !bytes.Equal(want, b) {
		return fmt.Errorf("stale contract output")
	}
	return nil
}
