package approval

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

const ReleaseFYIPath = "/playbook/fyis"
const ReleaseFYIQueuePath = "/api/queue?limit=1&text=false"

var ErrReleaseFYIs = errors.New("unread playbook releases unavailable")

type ReleaseFYI struct {
	ID         string    `json:"id"`
	Scope      string    `json:"scope"`
	Release    int64     `json:"release"`
	ReleasedAt time.Time `json:"released_at"`
}

func (f ReleaseFYI) Valid() bool {
	return ValidID(f.ID, "evt") && (f.Scope == "org" || f.Scope == "role:engineering") && f.Release > 0 && !f.ReleasedAt.IsZero()
}

// ReadReleaseFYIs projects only the owner-only queue summaries. It never
// opens a FYI (which would mark it read), and requests no sealed text.
func ReadReleaseFYIs(ctx context.Context, origin, person string, authorize func(http.Header)) ([]ReleaseFYI, error) {
	host, err := RecordEgress(origin)
	if err != nil || !ValidID(person, "act") || authorize == nil {
		return nil, ErrReleaseFYIs
	}
	client := questionClient(host)
	defer client.CloseIdleConnections()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+ReleaseFYIQueuePath, nil)
	if err != nil || ctx.Err() != nil {
		return nil, ErrReleaseFYIs
	}
	r.Header.Set("User-Agent", "beacon-app")
	authorize(r.Header)
	res, err := client.Do(r)
	if err != nil {
		return nil, ErrReleaseFYIs
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, ErrReleaseFYIs
	}
	const limit = 16 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	var reply struct {
		Person struct{ ID string }
		FYIs   []ReleaseFYI `json:"playbook_fyis"`
	}
	if err != nil || len(b) > limit || json.Unmarshal(b, &reply) != nil || reply.Person.ID != person || reply.FYIs == nil || len(reply.FYIs) > 50 {
		return nil, ErrReleaseFYIs
	}
	for _, fyi := range reply.FYIs {
		if !fyi.Valid() {
			return nil, ErrReleaseFYIs
		}
	}
	return reply.FYIs, nil
}
