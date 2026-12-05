package approval

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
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
	return ValidID(f.ID, "evt") && PlaybookSubject(f.Scope) != "" && f.Release > 0 && !f.ReleasedAt.IsZero()
}

// ReadReleaseFYIs projects only owner queue summaries and never opens a FYI.
// The running service shares its polled Inbox snapshot instead of re-opening
// the vault for each browser or assistant list request.
func ReadReleaseFYIs(ctx context.Context, origin, person string, authorize func(http.Header)) ([]ReleaseFYI, error) {
	c, err := NewSignalPlaybook(origin, person, authorize)
	if err != nil {
		return nil, ErrReleaseFYIs
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	b, err := c.read(ctx, ReleaseFYIQueuePath, 16<<20)
	var reply struct {
		Person struct{ ID string }
		FYIs   []ReleaseFYI `json:"playbook_fyis"`
	}
	if err != nil || json.Unmarshal(b, &reply) != nil || reply.Person.ID != person || reply.FYIs == nil {
		return nil, ErrReleaseFYIs
	}
	seen := make(map[string]bool)
	for _, row := range reply.FYIs {
		if !row.Valid() || seen[row.ID] {
			return nil, ErrReleaseFYIs
		}
		seen[row.ID] = true
	}
	return slices.Clip(reply.FYIs[:min(len(reply.FYIs), playbookFYIMax)]), nil
}

type PlaybookDiff struct {
	Before, After *PlaybookItem
	RawDiff       string `json:"-"`
}

func parsePlaybookDiff(raw json.RawMessage) (PlaybookDiff, error) {
	diff, err := ParseObject(raw)
	before, hasBefore := diff["before"]
	after, hasAfter := diff["after"]
	validItem := func(v any) bool { _, ok := v.(Object); return v == nil || ok }
	if err != nil || len(diff) != 2 || !hasBefore || !hasAfter || !validItem(before) || !validItem(after) {
		return PlaybookDiff{}, errPlaybook
	}
	b, err := Canonical(diff)
	var d PlaybookDiff
	if err != nil || json.Unmarshal(b, &d) != nil {
		return PlaybookDiff{}, errPlaybook
	}
	d.RawDiff = string(b)
	return d, nil
}

type ReleaseChange struct {
	Author, Why, Proposal string
	Evidence, Sources     []PlaybookEvidence
	OutsideDerived        *bool `json:"outside_derived"`
	Diff                  PlaybookDiff
}

type ReleaseFYIDetail struct {
	ReleaseFYI
	ReadAt       time.Time `json:"read_at"`
	ApprovedBy   string    `json:"approved_by"`
	RestoredFrom *struct {
		Release int64
		Event   *string
	} `json:"restored_from"`
	Changes   []ReleaseChange
	BaseEvent string
}

func (f ReleaseFYIDetail) BaseRelease() int64 { return f.Release - 1 }

var ErrPlaybookNotFound = errors.New("playbook item not found")

// OpenFYI is the only FYI receipt operation. Signal both opens the detail
// and preserves the paired person's first read time. No person in the request.
func (c *SignalPlaybook) OpenFYI(ctx context.Context, id string) (ReleaseFYIDetail, error) {
	if !ValidID(id, "evt") {
		return ReleaseFYIDetail{}, ErrPlaybookNotFound
	}
	res, err := c.request(ctx, http.MethodPost, "/api/playbook/fyi?id="+id, nil)
	if err != nil {
		return ReleaseFYIDetail{}, errPlaybook
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return ReleaseFYIDetail{}, ErrPlaybookNotFound
	}
	const limit = 4 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if res.StatusCode != http.StatusOK || err != nil || len(b) > limit {
		return ReleaseFYIDetail{}, errPlaybook
	}
	var reply struct {
		ReleaseFYIDetail
		Changes []struct {
			ReleaseChange
			Diff json.RawMessage
		}
		Restore struct {
			Subject, Type string
			Metadata      json.RawMessage
			Hash          string `json:"restore_sha256"`
		}
	}
	if json.Unmarshal(b, &reply) != nil || !reply.Valid() || reply.ID != id || !ValidID(reply.ApprovedBy, "act") ||
		reply.ReadAt.IsZero() || len(reply.Changes) < 1 || reply.Restore.Subject != PlaybookSubject(reply.Scope) || reply.Restore.Type != playbookRestoreType {
		return ReleaseFYIDetail{}, errPlaybook
	}
	m, err := ParseObject(reply.Restore.Metadata)
	base, _ := m["base"].(string)
	target, hasTarget := m["target"]
	targetID, _ := target.(string)
	hash, hashErr := digest(restoreBinding(reply.Scope, target, base))
	if err != nil || len(m) != 3 || m["op"] != "restore" || base != id || !hasTarget || hashErr != nil || hash != reply.Restore.Hash ||
		(reply.Release == 1 && target != nil) || (reply.Release > 1 && (!ValidID(targetID, "evt") || targetID == base)) {
		return ReleaseFYIDetail{}, errPlaybook
	}
	detail := reply.ReleaseFYIDetail
	detail.BaseEvent = targetID
	for _, change := range reply.Changes {
		diff, err := parsePlaybookDiff(change.Diff)
		if err != nil || !ValidID(change.Author, "act") || change.Why == "" || change.OutsideDerived == nil ||
			(change.Proposal != "" && !ValidID(change.Proposal, "evt")) {
			return ReleaseFYIDetail{}, errPlaybook
		}
		change.ReleaseChange.Diff = diff
		detail.Changes = append(detail.Changes, change.ReleaseChange)
	}
	return detail, nil
}
