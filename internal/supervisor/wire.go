package supervisor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

var (
	ErrUnconfirmed = errors.New("supervised processes stopped without confirmation")
	ErrSession     = errors.New("could not maintain the supervision session file")
	ErrReaper      = errors.New("supervision reaper unavailable")
	// ErrTimeout leaves supervision intact but does not prove the operation had no effect.
	ErrTimeout         = errors.New("supervision request timed out")
	ErrStopped         = errors.New("supervision is stopping or launch was cancelled")
	ErrLaunch          = errors.New("could not launch supervised process")
	ErrCheckoutChanged = errors.New("approved checkout changed before launch")
	ErrPrepareTimeout  = errors.New("prepared launch was not released in time")
	ErrBusy            = errors.New("run already live or the live run limit was reached")
	errUnreadablePeer  = errors.New("peer process could not be read")
)

const (
	maxFrame           = 1 << 20 // maximum local control/gate frame in bytes, not including the newline
	wireTimeout        = 2 * time.Second
	attributeWait      = 5 * time.Second
	fixedWait          = 10 * time.Second
	prepareReplyWait   = 15 * time.Second
	releaseReplyWait   = 15 * time.Second
	releaseExecWait    = 10 * time.Second
	stopReplyWait      = 10 * time.Second
	reaperReplyCeiling = time.Minute // a missed reply isn't loss of supervision; a wedged reaper is
	gracePeriod        = 15 * time.Second
	killWait           = 5 * time.Second
	prepareWait        = 5 * time.Second
	reaperSlack        = 3 * time.Second
	unconfirmed        = 4 // helper exit status, distinct from an unexpected death or protocol error
	codeStopped        = "stopped"
	codeLaunch         = "launch"
	codeCheckout       = "checkout_changed"
	codeExecutable     = "unsafe_executable"
	codeTimeout        = "launch_timeout"
	codeBusy           = "busy"
	codeSession        = "session"
	codeRecovery       = "unconfirmed"
	codeAttribute      = "attribute"
	codeReaper         = "reaper"
	bootstrapFailed    = 126
)

type Options struct {
	Jobs []FixedJob
	// Diagnostics receives fixed timeout and exit lines, with no job or peer details.
	Diagnostics io.Writer
	// Nonzero periods can shorten the production limits for fixture tests. The CLI does not expose them.
	Grace, KillWait, PrepareWait time.Duration
	AttributeWait                time.Duration
}

type periods struct{ Grace, KillWait, PrepareWait time.Duration }
type timing struct{ grace, killWait, prepare time.Duration }

func (p periods) timing() timing {
	limit := func(n, def time.Duration) time.Duration {
		if n <= 0 || n > def {
			return def
		}
		return n
	}
	return timing{limit(p.Grace, gracePeriod), limit(p.KillWait, killWait), limit(p.PrepareWait, prepareWait)}
}

// The protocol is private to a pair of anonymous pipes. Replies echo the request sequence;
// unsolicited run notifications have no sequence and carry the unique run ticket instead.
type request struct {
	Op      string
	Seq     uint64
	RunID   string     `json:",omitempty"`
	Ticket  uint64     `json:",omitempty"`
	PID     int        `json:",omitempty"`
	Command *Command   `json:",omitempty"`
	Jobs    []FixedJob `json:",omitempty"`
	Periods *periods   `json:",omitempty"`
	Until   int64      `json:",omitempty"` // absolute unix nanos; release must finish by then
	Receipt string     `json:",omitempty"` // durable permit nonce, only for actual agent.run requests
	Reason  string     `json:",omitempty"` // fixed stop code
}

type message struct {
	Seq      uint64 `json:",omitempty"`
	Error    string `json:",omitempty"`
	RunID    string `json:",omitempty"`
	PID      int    `json:",omitempty"`
	Finished uint64 `json:",omitempty"`
	Cleaned  bool   `json:",omitempty"` // the tree is confirmed gone, independently of launch outcome
	Exited   uint64 `json:",omitempty"`
	Exit     int    `json:",omitempty"`
	Reason   string `json:",omitempty"`
}

func (m message) validReply() bool {
	if m.Seq == 0 || m.Finished != 0 || m.Exited != 0 || m.Cleaned || m.Exit != 0 || m.Reason != "" {
		return false
	}
	if m.Error == "" {
		return m.PID >= 0 && (m.RunID == "" || m.PID == 0)
	}
	if m.PID != 0 || m.RunID != "" {
		return false
	}
	switch m.Error {
	case codeStopped, codeLaunch, codeCheckout, codeExecutable, codeTimeout, codeBusy, codeSession, codeRecovery, codeAttribute:
		return true
	default:
		return false
	}
}

func (m message) err() error {
	switch m.Error {
	case "":
		return nil
	case codeStopped:
		return ErrStopped
	case codeLaunch:
		return ErrLaunch
	case codeCheckout:
		return ErrCheckoutChanged
	case codeExecutable:
		return ErrUnsafeExecutable
	case codeTimeout:
		return ErrPrepareTimeout
	case codeBusy:
		return ErrBusy
	case codeSession:
		return ErrSession
	case codeRecovery:
		return ErrUnconfirmed
	case codeAttribute:
		return errUnreadablePeer
	default:
		return ErrReaper
	}
}

func wireScanner(f *os.File) *bufio.Scanner {
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 4096), maxFrame+1)
	s.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			return i + 1, data[:i], nil
		}
		if atEOF && len(data) != 0 {
			return 0, nil, ErrReaper // an incomplete frame is not a reply, even if it parses
		}
		return 0, nil, nil
	})
	return s
}

func decodeFrame(data []byte, frame any) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode(frame) == nil && d.Decode(new(json.RawMessage)) == io.EOF
}

func wireWrite(f *os.File, payload []byte, deadline time.Time) error {
	if err := f.SetWriteDeadline(deadline); err != nil {
		return err
	}
	_, err := f.Write(append(payload, '\n'))
	return err
}

func inheritedPipe(fd uintptr, name string) (*os.File, error) {
	f := os.NewFile(fd, name)
	if f == nil {
		return nil, ErrReaper
	}
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeNamedPipe == 0 {
		f.Close()
		return nil, ErrReaper
	}
	unix.CloseOnExec(int(fd))
	return f, nil
}
