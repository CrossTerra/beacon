package outbox

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type countedHistoryRead struct {
	r     io.ReaderAt
	calls int
	bytes int64
}

func (r *countedHistoryRead) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.r.ReadAt(p, off)
	r.calls++
	r.bytes += int64(n)
	return n, err
}

func historyFixture(t *testing.T) *os.File {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "collector")
	historyOK(t, os.Mkdir(dir, 0o700))
	f, err := os.OpenFile(filepath.Join(dir, FileName), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	historyOK(t, err)
	t.Cleanup(func() { f.Close() })
	return f
}

func historyOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func historyLine(t *testing.T, key, body string, at time.Time) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	line, err := json.Marshal(record{Key: key, Kind: Event, State: Pending, At: at, Body: body, SHA256: hex.EncodeToString(sum[:])})
	historyOK(t, err)
	return append(line, '\n')
}

func TestHistoryIndexBoundsWarmReadsOnLargeOutbox(t *testing.T) {
	f := historyFixture(t)
	w := bufio.NewWriterSize(f, 64<<10)
	const total = 4096
	const pageSize = 25
	body := `{"body":"` + strings.Repeat("x", 32<<10) + `"}`
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for i := range total {
		_, err := w.Write(historyLine(t, fmt.Sprint(i), body, at.Add(time.Duration(i)*time.Second)))
		historyOK(t, err)
	}
	historyOK(t, w.Flush())
	info, err := f.Stat()
	historyOK(t, err)
	ctx := t.Context()
	var index HistoryIndex
	historyOK(t, index.extend(ctx, f, info))
	if info.Size() < 128<<20 || len(index.items) != total {
		t.Fatal("large fixture was not indexed")
	}
	r := &countedHistoryRead{r: f}
	historyOK(t, index.extend(ctx, r, info))
	if r.calls != 0 {
		t.Fatalf("unchanged log was read %d times", r.calls)
	}
	first, err := index.page(ctx, r, 0, 0, pageSize)
	historyOK(t, err)
	if len(first.Items) != pageSize || first.Before == 0 || r.calls != pageSize || r.bytes > int64(pageSize)*(33<<10) {
		t.Fatalf("warm page read %d calls / %d bytes for %d items", r.calls, r.bytes, len(first.Items))
	}
	r.calls, r.bytes = 0, 0
	item, err := index.attempt(ctx, r, 1)
	historyOK(t, err)
	if item.Body != body || r.calls != 1 || r.bytes != index.items[1].length {
		t.Fatalf("warm detail read %d calls / %d bytes, not one record", r.calls, r.bytes)
	}
	// A receipt for the oldest item moves it to the top on a fresh visit,
	// but old cursors still read the states at their original watermark.
	line, err := json.Marshal(record{Key: "0", State: Sent, At: at.Add(total * time.Second), Status: 201})
	historyOK(t, err)
	line = append(line, '\n')
	_, err = f.Write(line)
	historyOK(t, err)
	info, err = f.Stat()
	historyOK(t, err)
	r.calls, r.bytes = 0, 0
	historyOK(t, index.extend(ctx, r, info))
	if r.calls != 1 || r.bytes != int64(len(line)) {
		t.Fatalf("appended receipt reread old records: %d calls / %d bytes", r.calls, r.bytes)
	}
	newest, err := index.page(ctx, r, 0, 0, 1)
	historyOK(t, err)
	if len(newest.Items) != 1 || newest.Items[0].ID != 1 || newest.Items[0].State != Sent {
		t.Fatal("newest page did not advance the outcome")
	}
	r.calls, r.bytes = 0, 0
	older, err := index.page(ctx, r, first.End, first.Before, pageSize)
	historyOK(t, err)
	if len(older.Items) != pageSize || r.calls != pageSize || !older.Items[0].At.Before(first.Items[pageSize-1].At) {
		t.Fatal("older page did not stay at its watermark or read exactly one record per item")
	}
}

type pausedHistoryRead struct {
	r       io.ReaderAt
	started chan struct{}
	resume  chan struct{}
}

func (r *pausedHistoryRead) ReadAt(p []byte, off int64) (int, error) {
	if r.started != nil {
		close(r.started)
		r.started = nil
		<-r.resume
	}
	return r.r.ReadAt(p, off)
}

func TestHistoryIndexConcurrentAppendCompletesOnNextRefresh(t *testing.T) {
	f := historyFixture(t)
	at := time.Now()
	one := historyLine(t, "one", `{}`, at)
	two := historyLine(t, "two", `{}`, at.Add(time.Second))
	partial := len(two) / 2
	_, err := f.Write(append(one, two[:partial]...))
	historyOK(t, err)
	info, err := f.Stat()
	historyOK(t, err)
	ctx := t.Context()
	started, resume := make(chan struct{}), make(chan struct{})
	var index HistoryIndex
	done := make(chan error, 1)
	go func() { done <- index.extend(ctx, &pausedHistoryRead{r: f, started: started, resume: resume}, info) }()
	<-started
	_, appendErr := f.Write(two[partial:])
	close(resume)
	historyOK(t, <-done)
	historyOK(t, appendErr)
	if index.complete != int64(len(one)) || len(index.items) != 1 {
		t.Fatal("scan crossed its fstat boundary or indexed a partial line")
	}
	info, err = f.Stat()
	historyOK(t, err)
	r := &countedHistoryRead{r: f}
	historyOK(t, index.extend(ctx, r, info))
	if index.complete != info.Size() || len(index.items) != 2 || r.bytes != int64(len(two)) {
		t.Fatal("refresh did not resume at the last complete record")
	}
}

func TestHistoryIndexResetsOnTruncationAndReplacement(t *testing.T) {
	f := historyFixture(t)
	dir := filepath.Dir(f.Name())
	at := time.Now()
	one := historyLine(t, "one", `{"title":"first"}`, at)
	two := historyLine(t, "two", `{"title":"other"}`, at.Add(-time.Second))
	_, err := f.Write(append(one, two...))
	historyOK(t, err)
	var h HistoryIndex
	p, err := h.Page(t.Context(), dir, 0, 0, 25)
	historyOK(t, err)
	if len(p.Items) != 2 || p.Items[0].ID != 1 {
		t.Fatal("expected timestamp order rather than log order")
	}
	historyOK(t, f.Truncate(int64(len(one))))
	if _, err := h.Attempt(t.Context(), dir, int64(len(one))+1); !errors.Is(err, ErrHistoryPosition) {
		t.Fatalf("truncated attempt still accessible: %v", err)
	}
	replacement := filepath.Join(dir, "replacement")
	line := historyLine(t, "new", `{"title":"third"}`, at)
	if len(line) != len(one) {
		t.Fatal("replacement fixture should have the same size")
	}
	historyOK(t, os.WriteFile(replacement, line, 0o600))
	historyOK(t, os.Rename(replacement, f.Name()))
	a, err := h.Attempt(t.Context(), dir, 1)
	historyOK(t, err)
	if a.Body != `{"title":"third"}` {
		t.Fatal("same-sized replacement did not rebuild the index")
	}
}
