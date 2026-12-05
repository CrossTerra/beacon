package approval

import (
	"errors"
	"time"
)

const ReleaseFYIPath = "/playbook/fyis"
const ReleaseFYIQueuePath = "/api/queue?limit=1&text=false"

var ErrReleaseFYIs = errors.New("unread playbook releases unavailable")

// ReleaseFYI is the read-only owner summary shared by the inbox, review and MCP.
type ReleaseFYI struct {
	ID         string    `json:"id"`
	Scope      string    `json:"scope"`
	Release    int64     `json:"release"`
	ReleasedAt time.Time `json:"released_at"`
}

func (f ReleaseFYI) Valid() bool {
	return ValidID(f.ID, "evt") && PlaybookSubject(f.Scope) != "" && f.Release > 0 && !f.ReleasedAt.IsZero()
}
