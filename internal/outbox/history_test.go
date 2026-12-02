package outbox

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoryPreservesRequestAttemptsAndDoesNotRepairTornTail(t *testing.T) {
	var index HistoryIndex
	dir := filepath.Join(t.TempDir(), "collector")
	at := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	w, err := Open(dir, func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const original = `{"title":"first projection","body":"first body"}`
	const revised = ` {"title":"second projection"} `
	check(w.AppendDecided(Event, "item", "test", "old-rule", []byte(original), []byte(`{"title":"not the request"}`)))
	at = at.Add(time.Minute)
	refusedAt := at
	check(w.Mark("item", Rejected, "", 422, "invalid", "not displayable"))
	check(w.Requeue("item", []byte(revised)))
	at = at.Add(time.Minute)
	check(w.Mark("item", Replayed, "evt_example", 200, "", ""))
	check(w.AppendDecided(Event, "other", "test", "other-rule", []byte(`{}`), []byte(`{}`)))
	check(w.Mark("other", Rejected, "", 422, "invalid", ""))
	at = at.Add(time.Minute)
	check(w.Supersede("other", TierHold))
	check(w.Append(Coverage, "status", "test", "", []byte(`{}`)))
	_, err = w.file.WriteString(`{"key":"torn"`)
	check(err)
	file := filepath.Join(dir, FileName)
	before, err := os.ReadFile(file)
	check(err)
	p, err := index.Page(t.Context(), dir, 0, 0, 2)
	check(err)
	if len(p.Items) != 2 || p.Items[0].State != Rejected || p.Items[0].Rule != "other-rule" || p.Items[1].State != Replayed ||
		p.Items[1].Body != revised || p.Items[1].Rule != "" || p.Items[1].EventID != "evt_example" || p.Before != p.Items[1].ID {
		t.Fatal("history lost attempt boundaries, included maintenance, or attributed an unrecorded retry rule")
	}
	next, err := index.Page(t.Context(), dir, p.End, p.Before, 2)
	check(err)
	if len(next.Items) != 1 || next.Items[0].State != Rejected || next.Items[0].Rule != "old-rule" || next.Items[0].Body != original || !next.Items[0].At.Equal(refusedAt) {
		t.Fatal("original refusal was lost")
	}
	item, err := index.Attempt(t.Context(), dir, next.Items[0].ID)
	check(err)
	if item != next.Items[0] {
		t.Fatal("detail does not refer to the same request as the list")
	}
	after, err := os.ReadFile(file)
	check(err)
	if !bytes.Equal(before, after) || p.End >= int64(len(after)) || !w.Locked(dir) {
		t.Fatal("reader changed the log, counted the torn tail, or disturbed the writer")
	}
}

func TestHistoryRejectsNonPrivateFilesAndDoesNotCreateMissingFiles(t *testing.T) {
	var index HistoryIndex
	root := t.TempDir()
	dir := filepath.Join(root, "collector")
	p, err := index.Page(t.Context(), dir, 0, 0, 25)
	if err != nil || len(p.Items) != 0 {
		t.Fatalf("absent history: page=%v err=%v", p, err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reader created a directory: %v", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, FileName)
	outside := filepath.Join(root, "outside")
	if err := os.WriteFile(outside, []byte("synthetic, not an outbox"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, file); err != nil {
		t.Fatal(err)
	}
	if _, err := index.Page(t.Context(), dir, 0, 0, 25); err == nil {
		t.Fatal("accepted a symlink")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := index.Attempt(t.Context(), dir, 1); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("read a nonprivate file: %v", err)
	}
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("damaged complete line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err = index.Page(t.Context(), dir, 0, 0, 25)
	if err != nil || !p.IgnoredTail || len(p.Items) != 0 {
		t.Fatalf("last corrupt record not skipped with notice: %v, %v", p, err)
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString("{}\n")
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := index.Page(t.Context(), dir, 0, 0, 25); err == nil {
		t.Fatal("corrupt interior record was skipped")
	}
}
