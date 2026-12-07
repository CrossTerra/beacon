package contracttest

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/CrossTerra/beacon/internal/buildinfo"
)

type manifest struct {
	Format int               `json:"format"`
	Files  map[string]string `json:"files"`
	Set    string            `json:"set_sha256"`
}

func TestProtocolManifest(t *testing.T) {
	const dir = "../../contracts"
	path := filepath.Join(dir, "manifest.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var previous manifest
	if err := json.Unmarshal(data, &previous); err != nil || previous.Format < 1 {
		t.Fatal("manifest needs a positive format", err)
	}
	if previous.Format != buildinfo.ContractFormat || previous.Format > 999 {
		t.Fatal("build contract format must match the manifest and fit the wire format")
	}
	entries, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(entries) < 2 {
		t.Fatal("missing contract files", err)
	}
	sort.Strings(entries)
	next := manifest{Format: previous.Format, Files: make(map[string]string)}
	var set bytes.Buffer
	for _, entry := range entries {
		if entry == path {
			continue
		}
		b, err := os.ReadFile(entry)
		if err != nil || !json.Valid(b) {
			t.Fatalf("%s: invalid contract file (%v)", entry, err)
		}
		name := filepath.Base(entry)
		sha := fmt.Sprintf("%x", sha256.Sum256(b))
		next.Files[name] = sha
		fmt.Fprintf(&set, "%s  %s\n", sha, name)
	}
	next.Set = fmt.Sprintf("%x", sha256.Sum256(set.Bytes()))
	Check(t, path, next)
}
