package outbox

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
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
	digest  string
}

// ErrHistoryPosition indicates an absent item or invalid paging position.
var ErrHistoryPosition = errors.New("outbox: history position not found")

// HistoryPage holds one page of attempts, newest answer or queue time first.
// End pins the complete prefix for subsequent pages; Before is the next cursor.
type HistoryPage struct {
	Items       []Attempt
	End, Before int64
}

// ReadHistoryPage opens a private outbox for display without creating, locking
// or repairing it. Pass zero for end and before to start a new paging sequence.
func ReadHistoryPage(ctx context.Context, dir string, end, before int64, limit int) (HistoryPage, error) {
	if end < 0 || before < 0 || (end == 0) != (before == 0) || limit < 1 {
		return HistoryPage{}, ErrHistoryPosition
	}
	var page HistoryPage
	err := readHistory(ctx, dir, end, func(f *os.File, attempts []Attempt, size int64) error {
		slices.SortFunc(attempts, func(a, b Attempt) int {
			if c := b.At.Compare(a.At); c != 0 {
				return c
			}
			return cmp.Compare(b.ID, a.ID)
		})
		if before != 0 {
			i := slices.IndexFunc(attempts, func(a Attempt) bool { return a.ID == before })
			if i < 0 {
				return ErrHistoryPosition
			}
			attempts = attempts[i+1:]
		}
		page.End = size
		if len(attempts) > limit {
			page.Before = attempts[limit-1].ID
			attempts = attempts[:limit]
		}
		for i := range attempts {
			if err := attempts[i].loadBody(ctx, f, size); err != nil {
				return err
			}
		}
		page.Items = attempts
		return nil
	})
	return page, err
}

// ReadHistoryAttempt reads an item by its log position, including its exact
// request bytes and the latest known outcome for that attempt only.
func ReadHistoryAttempt(ctx context.Context, dir string, id int64) (Attempt, error) {
	var item Attempt
	if id <= 0 {
		return item, ErrHistoryPosition
	}
	err := readHistory(ctx, dir, 0, func(f *os.File, attempts []Attempt, size int64) error {
		i := slices.IndexFunc(attempts, func(a Attempt) bool { return a.ID == id })
		if i < 0 {
			return ErrHistoryPosition
		}
		item = attempts[i]
		return item.loadBody(ctx, f, size)
	})
	return item, err
}

func readHistory(ctx context.Context, dir string, end int64, view func(*os.File, []Attempt, int64) error) error {
	f, err := openHistory(dir)
	if errors.Is(err, os.ErrNotExist) {
		if end != 0 {
			return ErrHistoryPosition
		}
		return view(nil, nil, 0)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	size := info.Size()
	if end > size {
		return ErrHistoryPosition
	}
	if end != 0 {
		size = end
	}
	var attempts []Attempt
	byKey := map[string]int{}
	o := Outbox{entries: map[string]*Entry{}}
	complete, err := walkRecords(historyRead{ctx, io.NewSectionReader(f, 0, size)}, FileName, false, func(offset int64, rec record) error {
		if err := o.apply(rec); err != nil {
			return err
		}
		e := o.entries[rec.Key]
		// Replay verifies digests and transitions, but only the requested
		// rows get their bodies back. Keep just the presence of a decision
		// for retry validation; neither decisions nor failure text are shown.
		e.Body, e.Closes, e.Message = nil, nil, ""
		if len(e.Decision) != 0 {
			e.Decision = decisionPresent
		}
		if e.Kind != Event {
			return nil
		}
		switch rec.State {
		case Pending:
			byKey[rec.Key] = len(attempts)
			// A re-projection may use a different rule; the original rule is
			// not evidence of which rule produced this attempt.
			attempts = append(attempts, Attempt{ID: offset + 1, At: rec.At, State: Pending, Rule: rec.Rule, digest: rec.SHA256})
		case Sent, Replayed, Rejected:
			a := &attempts[byKey[rec.Key]]
			a.At, a.State, a.EventID = rec.At, rec.State, rec.EventID
		}
		return nil
	})
	if err != nil {
		return err
	}
	if end != 0 && end != complete {
		return ErrHistoryPosition
	}
	return view(f, attempts, complete)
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

func (a *Attempt) loadBody(ctx context.Context, f *os.File, end int64) error {
	line, err := bufio.NewReader(historyRead{ctx, io.NewSectionReader(f, a.ID-1, end-a.ID+1)}).ReadBytes('\n')
	if err != nil {
		return err
	}
	var rec record
	if err := json.Unmarshal(line, &rec); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(rec.Body))
	if hex.EncodeToString(sum[:]) != a.digest {
		return errors.New("outbox: request changed during history read")
	}
	a.Body = rec.Body
	return nil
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
