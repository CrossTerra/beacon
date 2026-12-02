package outbox

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"golang.org/x/sys/unix"
)

// Attempt is one projected item request, not the latest value of an event key.
// ID is its one-based position in the append-only file. At is the local queue
// time or the time Beacon recorded Signal's answer, not the source event time.
type Attempt struct {
	ID      int64
	At      time.Time
	State   State
	Rule    string
	EventID string
	Body    string
}

// ErrHistoryPosition indicates an absent item or invalid paging position.
var ErrHistoryPosition = errors.New("outbox: history position not found")

// HistoryPage holds one page of attempts, newest answer or queue time first.
// End pins the complete prefix for subsequent pages; Before is the next cursor.
type HistoryPage struct {
	Items       []Attempt
	End, Before int64
	IgnoredTail bool
}

// HistoryIndex retains offsets and delivery metadata, never request or decision
// content. The caller serializes access. Its zero value is ready to use.
type HistoryIndex struct {
	observed os.FileInfo
	complete int64
	ends     []int64 // valid record boundaries, including non-item records
	badTail  bool
	finished bool // this size was scanned through to EOF (possibly with an ignored tail)
	replay   Outbox
	latest   map[string]*historyItem
	items    map[int64]*historyItem
	ordered  []historyRank // oldest first; includes both versions of a resolved item
	sorted   int           // prefix already sorted
}

type historyItem struct {
	id, length int64
	digest     string
	queued     time.Time
	answered   int64 // end offset of the answer record, or zero
	at         time.Time
	state      State
	eventID    string
}

type historyRank struct {
	item  *historyItem
	final bool
}

func (r historyRank) time() time.Time {
	if r.final {
		return r.item.at
	}
	return r.item.queued
}

func (r historyRank) visible(end int64) bool {
	if r.final {
		return r.item.answered <= end
	}
	return r.item.id-1+r.item.length <= end && (r.item.answered == 0 || r.item.answered > end)
}

func compareRank(a, b historyRank) int {
	if c := a.time().Compare(b.time()); c != 0 {
		return c
	}
	if c := cmp.Compare(a.item.id, b.item.id); c != 0 {
		return c
	}
	if a.final == b.final {
		return 0
	}
	if a.final {
		return 1
	}
	return -1
}

// Page opens the private outbox without creating, locking or repairing it.
// Pass zero for end and before to start a new paging sequence.
func (h *HistoryIndex) Page(ctx context.Context, dir string, end, before int64, limit int) (HistoryPage, error) {
	if end < 0 || before < 0 || (end == 0) != (before == 0) || limit < 1 {
		return HistoryPage{}, ErrHistoryPosition
	}
	f, err := h.refresh(ctx, dir)
	if err != nil {
		return HistoryPage{}, err
	}
	if f != nil {
		defer f.Close()
	}
	return h.page(ctx, f, end, before, limit)
}

func (h *HistoryIndex) page(ctx context.Context, r io.ReaderAt, end, before int64, limit int) (HistoryPage, error) {
	if end == 0 {
		end = h.complete
	} else if _, ok := slices.BinarySearch(h.ends, end); !ok {
		return HistoryPage{}, ErrHistoryPosition
	}
	h.sortRanks()
	start := len(h.ordered)
	if before != 0 {
		i := h.items[before]
		if i == nil {
			return HistoryPage{}, ErrHistoryPosition
		}
		rank := historyRank{i, i.answered != 0 && i.answered <= end}
		if !rank.visible(end) {
			return HistoryPage{}, ErrHistoryPosition
		}
		start = sort.Search(len(h.ordered), func(j int) bool { return compareRank(h.ordered[j], rank) >= 0 })
	}
	p := HistoryPage{End: end, IgnoredTail: h.badTail && end == h.complete}
	for j := start - 1; j >= 0; j-- {
		if err := ctx.Err(); err != nil {
			return HistoryPage{}, err
		}
		rank := h.ordered[j]
		if !rank.visible(end) {
			continue
		}
		if len(p.Items) == limit {
			p.Before = p.Items[limit-1].ID
			break
		}
		a, err := rank.load(ctx, r)
		if err != nil {
			return HistoryPage{}, err
		}
		p.Items = append(p.Items, a)
	}
	return p, nil
}

// Attempt reads an item by its log position, including its exact
// request bytes and the latest known outcome for that attempt only.
func (h *HistoryIndex) Attempt(ctx context.Context, dir string, id int64) (Attempt, error) {
	if id <= 0 {
		return Attempt{}, ErrHistoryPosition
	}
	f, err := h.refresh(ctx, dir)
	if err != nil {
		return Attempt{}, err
	}
	if f != nil {
		defer f.Close()
	}
	return h.attempt(ctx, f, id)
}

func (h *HistoryIndex) attempt(ctx context.Context, r io.ReaderAt, id int64) (Attempt, error) {
	i := h.items[id]
	if i == nil {
		return Attempt{}, ErrHistoryPosition
	}
	return (historyRank{i, i.answered != 0}).load(ctx, r)
}

func (h *HistoryIndex) refresh(ctx context.Context, dir string) (*os.File, error) {
	f, err := openHistory(dir)
	if errors.Is(err, os.ErrNotExist) {
		*h = HistoryIndex{}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil {
		err = h.extend(ctx, f, info)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (h *HistoryIndex) extend(ctx context.Context, r io.ReaderAt, info os.FileInfo) error {
	size := info.Size()
	previous := h.observed
	if previous == nil || !os.SameFile(previous, info) || size < previous.Size() ||
		size == previous.Size() && !info.ModTime().Equal(previous.ModTime()) {
		*h = HistoryIndex{replay: Outbox{entries: map[string]*Entry{}}, latest: map[string]*historyItem{}, items: map[int64]*historyItem{}}
	} else if previous.Size() == size && h.finished {
		return nil
	}
	h.observed, h.finished, h.badTail = info, false, false
	// Read only the prefix visible at fstat. If a writer is in the middle of
	// appending, resume from the last newline on the next refresh.
	br := bufio.NewReaderSize(historyRead{ctx, io.NewSectionReader(r, h.complete, size-h.complete)}, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return err // keep progress; the next request can resume the cold scan
		}
		line, err := br.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			h.finished = true
			return nil
		}
		if err != nil {
			return err
		}
		end := h.complete + int64(len(line))
		var rec record
		if err = json.Unmarshal(line, &rec); err == nil {
			err = h.replay.apply(rec)
		}
		if err != nil {
			// An invalid final complete line is not evidence of delivery. Do
			// not advance past it: the writer may repair it before appending.
			if _, tailErr := br.ReadBytes('\n'); errors.Is(tailErr, io.EOF) {
				h.badTail, h.finished = true, true
				return nil
			}
			return fmt.Errorf("outbox: invalid history record at offset %d", h.complete)
		}
		h.index(rec, end)
		h.complete = end
		h.ends = append(h.ends, end)
	}
}

func (h *HistoryIndex) index(rec record, end int64) {
	e := h.replay.entries[rec.Key]
	// Replay checks digests and transitions. It only needs the presence of
	// a prior decision to distinguish a re-projection from a new decision.
	e.Body, e.Closes, e.Message = nil, nil, ""
	e.Subject, e.Rule = "", ""
	h.replay.order = h.replay.order[:0]
	if len(e.Decision) != 0 {
		e.Decision = decisionPresent
	}
	if e.Kind != Event {
		return
	}
	switch rec.State {
	case Pending:
		i := &historyItem{id: h.complete + 1, length: end - h.complete, digest: rec.SHA256, queued: rec.At}
		h.items[i.id], h.latest[rec.Key] = i, i
		h.addRank(historyRank{i, false})
	case Sent, Replayed, Rejected:
		i := h.latest[rec.Key]
		i.answered, i.at, i.state, i.eventID = end, rec.At, rec.State, rec.EventID
		delete(h.latest, rec.Key)
		h.addRank(historyRank{i, true})
	}
}

func (h *HistoryIndex) addRank(rank historyRank) {
	n := len(h.ordered)
	if h.sorted == n && (n == 0 || compareRank(h.ordered[n-1], rank) <= 0) {
		h.sorted++ // fast path for increasing timestamps (including appended requests)
	}
	h.ordered = append(h.ordered, rank)
}

func (h *HistoryIndex) sortRanks() {
	if h.sorted == len(h.ordered) {
		return
	}
	// Usually only the newly indexed suffix is unordered. Sorting a slice
	// already ordered except at the tail is avoided by merging the two runs.
	tail := h.ordered[h.sorted:]
	slices.SortFunc(tail, compareRank)
	if h.sorted != 0 {
		first := sort.Search(h.sorted, func(j int) bool { return compareRank(h.ordered[j], tail[0]) > 0 })
		if first < h.sorted {
			right := slices.Clone(tail)
			left := h.ordered[first:h.sorted]
			for j := len(h.ordered) - 1; len(right) != 0; j-- {
				if len(left) != 0 && compareRank(left[len(left)-1], right[len(right)-1]) > 0 {
					h.ordered[j], left = left[len(left)-1], left[:len(left)-1]
				} else {
					h.ordered[j], right = right[len(right)-1], right[:len(right)-1]
				}
			}
		}
	}
	h.sorted = len(h.ordered)
}

var decisionPresent = []byte{1}

type historyRead struct {
	ctx context.Context
	io.Reader
}

func (r historyRead) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func (rank historyRank) load(ctx context.Context, r io.ReaderAt) (Attempt, error) {
	i := rank.item
	line := make([]byte, i.length)
	_, err := io.ReadFull(historyRead{ctx, io.NewSectionReader(r, i.id-1, i.length)}, line)
	if err != nil {
		return Attempt{}, err
	}
	var rec struct{ Body, Rule string }
	if err := json.Unmarshal(line, &rec); err != nil {
		return Attempt{}, err
	}
	sum := sha256.Sum256([]byte(rec.Body))
	if hex.EncodeToString(sum[:]) != i.digest {
		return Attempt{}, errors.New("outbox: request changed during history read")
	}
	// A re-projection may use a different rule; read only the rule recorded
	// with these exact bytes, never the preceding attempt's rule.
	a := Attempt{ID: i.id, At: rank.time(), State: Pending, Rule: rec.Rule, Body: rec.Body}
	if rank.final {
		a.State, a.EventID = i.state, i.eventID
	}
	return a, nil
}

// The web reader accepts only private regular files in the selected collector
// directory. Pin that directory and never follow a symlink at either leaf.
func openHistory(dir string) (*os.File, error) {
	d, err := unix.Open(filepath.Clean(dir), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(d)
	if err := checkHistoryMode(d, unix.S_IFDIR|0o700); err != nil {
		return nil, err
	}
	f, err := unix.Openat(d, FileName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := checkHistoryMode(f, unix.S_IFREG|0o600); err != nil {
		unix.Close(f)
		return nil, err
	}
	return os.NewFile(uintptr(f), FileName), nil
}

func checkHistoryMode(fd int, mode uint16) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if int(st.Uid) != os.Getuid() || uint32(st.Mode) != uint32(mode) || mode&unix.S_IFMT == unix.S_IFREG && st.Nlink != 1 {
		return os.ErrPermission
	}
	return nil
}
