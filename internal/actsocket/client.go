package actsocket

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

// Call sends one Go socket request. Ownership and modes, then kernel uid, are checked before any bytes
// are sent. This client is not used for Beacon.app's signed socket.
func Call(ctx context.Context, dir string, request approval.Object, wait time.Duration) ([]byte, error) {
	b, _, err := call(ctx, dir, request, wait, "", nil)
	return b, err
}

const bindJournal = "bind-journal"

var errJournalBinding = errors.New("could not bind the Go proposal socket to the expected journal")

// CallInJournal sends a proposal or status request only after the peer confirms its live journal
// on this connection. A non-nil beforeSend check runs after that confirmation; an error closes
// the connection without sending the request. The outcome must name the same journal. There is no fallback.
func CallInJournal(ctx context.Context, dir, journal string, request approval.Object, beforeSend func() error) (approval.Object, error) {
	if !approval.ValidID(journal, "jrn") || request["op"] != "propose" && request["op"] != "get" {
		return nil, errJournalBinding
	}
	_, answer, err := call(ctx, dir, request, 0, journal, beforeSend)
	return answer, err
}

func call(ctx context.Context, dir string, request approval.Object, wait time.Duration, journal string, beforeSend func() error) ([]byte, approval.Object, error) {
	frame, err := marshalFrame(request, FrameMax)
	if err != nil {
		return nil, nil, err
	}
	c, err := dial(ctx, dir)
	if err != nil {
		return nil, nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	r := bufio.NewReaderSize(c, FrameMax)
	if journal != "" {
		check, err := marshalFrame(approval.Object{"op": bindJournal, "journal_id": journal}, FrameMax)
		if err != nil {
			return nil, nil, err
		}
		_, answer, err := exchange(ctx, c, r, check, 0)
		if err != nil || len(answer) != 1 || answer["journal_id"] != journal {
			return nil, nil, errJournalBinding
		}
		if beforeSend != nil {
			if err := beforeSend(); err != nil {
				return nil, nil, err
			}
		}
	}
	b, answer, err := exchange(ctx, c, r, frame, wait)
	if err != nil {
		return nil, nil, err
	}
	if journal != "" && answer["journal_id"] != journal {
		return nil, nil, errJournalBinding
	}
	return b, answer, nil
}

func exchange(ctx context.Context, c *net.UnixConn, r *bufio.Reader, frame []byte, wait time.Duration) ([]byte, approval.Object, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := c.SetWriteDeadline(time.Now().Add(frameTimeout)); err != nil {
		return nil, nil, err
	}
	if _, err := c.Write(frame); err != nil {
		return nil, nil, err
	}
	if err := c.SetReadDeadline(time.Now().Add(frameTimeout + min(max(wait, 0), MaxWait*time.Second))); err != nil {
		return nil, nil, err
	}
	line, err := r.ReadSlice('\n')
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, errors.New("the Go proposal socket did not return a complete reply")
	}
	line = line[:len(line)-1]
	answer, err := approval.ParseObject(line)
	if err != nil {
		return nil, nil, errors.New("the Go proposal socket returned an invalid reply")
	}
	return line, answer, nil
}

// ErrFrameTooLarge from Call means the request was refused before dialing the socket.
var ErrFrameTooLarge = errors.New("the request is larger than one 256 KiB frame")

func marshalFrame(object approval.Object, limit int) ([]byte, error) {
	b, err := json.Marshal(object)
	if err != nil {
		return nil, err
	}
	if len(b) >= limit {
		return nil, ErrFrameTooLarge
	}
	return append(b, '\n'), nil
}
