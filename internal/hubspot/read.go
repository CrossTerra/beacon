package hubspot

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"time"
)

const (
	ownerProperty = "hubspot_owner_id"
	assignedDate  = "hubspot_owner_assigneddate"
	objectID      = "hs_object_id"
	noteBody      = "hs_note_body"
	batchSize     = 50 // HubSpot rejects more than 50 inputs when propertiesWithHistory is set.
	pageSize      = 200
	notePageSize  = 50 // Leave room for note bodies under the reply size cap.
)

// HubSpot uses both JSON numbers and strings for IDs (and, across APIs, for paging tokens).
type wireString string

func (s *wireString) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		*s = ""
		return nil
	}
	if len(b) > 0 && b[0] == '"' {
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			return errBadReply
		}
		*s = wireString(v)
		return nil
	}
	if _, err := strconv.ParseUint(string(b), 10, 64); err != nil {
		return errBadReply
	}
	*s = wireString(b)
	return nil
}

type object struct {
	ID         string              `json:"id"`
	Archived   bool                `json:"archived"`
	URL        string              `json:"url"`
	Created    time.Time           `json:"createdAt"`
	Updated    time.Time           `json:"updatedAt"`
	Properties map[string]string   `json:"properties"`
	History    map[string][]change `json:"propertiesWithHistory"`
}

type change struct {
	Value string     `json:"value"`
	At    time.Time  `json:"timestamp"`
	User  wireString `json:"updatedByUserId"`
}

func modified(kind string) string {
	if kind == "contacts" {
		return "lastmodifieddate"
	}
	return "hs_lastmodifieddate"
}

func stamp(v string) time.Time {
	if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
		return time.UnixMilli(n).UTC()
	}
	t, _ := time.Parse(time.RFC3339Nano, v)
	return t.UTC()
}

type filter struct {
	Property string   `json:"propertyName"`
	Op       string   `json:"operator"`
	Value    string   `json:"value,omitempty"`
	Values   []string `json:"values,omitempty"`
}

func is(prop, op, value string) filter { return filter{Property: prop, Op: op, Value: value} }

type filterGroup struct {
	Filters []filter `json:"filters"`
}

type searchInput struct {
	Properties []string      `json:"properties"`
	Sorts      []string      `json:"sorts"`
	Groups     []filterGroup `json:"filterGroups,omitempty"`
	Limit      int           `json:"limit"`
	After      string        `json:"after,omitempty"`
}

type paging struct {
	Next struct {
		After wireString `json:"after"`
	} `json:"next"`
}

type searchReply struct {
	Results []object `json:"results"`
	Total   int      `json:"total"`
	Paging  paging   `json:"paging"`
}

func number(n int64) string { return strconv.FormatInt(n, 10) }

// search visits each ID once. When we approach the cap we drain the timestamp at the boundary separately
// before moving past it. HubSpot only supports one sort: a strict time advance alone would lose ties.
func (p *pass) search(ctx context.Context, kind string, properties []string, filters []filter, visit func(object) error) error {
	seen := map[string]bool{}
	once := func(o object) error {
		if o.Archived || seen[o.ID] {
			return nil
		}
		seen[o.ID] = true
		return visit(o)
	}
	prop := modified(kind)
	properties = append(slices.Clone(properties), prop)
	floor := int64(0)
	for {
		f := slices.Clone(filters)
		if floor != 0 {
			f = append(f, is(prop, "GT", number(floor)))
		}
		last, capped, err := p.searchPages(ctx, kind, properties, f, once)
		if err != nil || !capped {
			return err
		}
		if last <= floor {
			return errBadReply
		}
		tie := append(slices.Clone(filters), is(prop, "EQ", number(last)))
		if err := p.searchTie(ctx, kind, properties, tie, 1, math.MaxInt64, once); err != nil {
			return err
		}
		floor = last
	}
}

func (p *pass) searchTie(ctx context.Context, kind string, props []string, filters []filter, lo, hi int64, visit func(object) error) error {
	f := slices.Clone(filters)
	if lo != 1 {
		f = append(f, is(objectID, "GTE", number(lo)))
	}
	if hi != math.MaxInt64 {
		f = append(f, is(objectID, "LTE", number(hi)))
	}
	_, capped, err := p.searchPages(ctx, kind, props, f, visit)
	if err != nil || !capped {
		return err
	}
	if lo == hi {
		return errBadReply
	}
	mid := lo + (hi-lo)/2
	if err := p.searchTie(ctx, kind, props, filters, lo, mid, visit); err != nil {
		return err
	}
	return p.searchTie(ctx, kind, props, filters, mid+1, hi, visit)
}

func (p *pass) searchPages(ctx context.Context, kind string, props []string, filters []filter, visit func(object) error) (int64, bool, error) {
	prop := modified(kind)
	limit := pageSize
	if kind == "notes" {
		limit = notePageSize
	}
	capBoundary := 10000 - limit
	in := searchInput{Properties: props, Sorts: []string{prop}, Limit: limit, Groups: []filterGroup{{Filters: filters}}}
	var last int64
	count, offset := 0, 0
	for {
		var page searchReply
		if err := p.post(ctx, objects+kind+"/search", kind, in, &page); err != nil {
			return 0, false, err
		}
		if page.Results == nil || len(page.Results) > limit {
			return 0, false, errBadReply
		}
		for _, o := range page.Results {
			t := stamp(o.Properties[prop])
			if t.IsZero() {
				t = o.Updated
			}
			if !numericID.MatchString(o.ID) || t.IsZero() || t.UnixMilli() < last {
				return 0, false, errBadReply
			}
			last = t.UnixMilli()
			if err := visit(o); err != nil {
				return 0, false, err
			}
		}
		count += len(page.Results)
		after := string(page.Paging.Next.After)
		if after == "" {
			return last, count >= capBoundary && page.Total > count, nil
		}
		next, err := strconv.Atoi(after)
		if err != nil || next <= offset || len(page.Results) == 0 {
			return 0, false, errBadReply
		}
		if count >= capBoundary || next >= capBoundary {
			return last, true, nil
		}
		in.After, offset = after, next
	}
}

type readID struct {
	ID    string `json:"id"`
	After string `json:"after,omitempty"`
}

type batchInput struct {
	Inputs     []readID `json:"inputs"`
	Properties []string `json:"properties,omitempty"`
	History    []string `json:"propertiesWithHistory,omitempty"`
}

type batchStatus struct {
	Status    string       `json:"status"`
	NumErrors int          `json:"numErrors"`
	Errors    []apiProblem `json:"errors"`
}

func (b batchStatus) check() error {
	if b.Status != "" && b.Status != "COMPLETE" || b.NumErrors > len(b.Errors) {
		return errBadReply
	}
	for _, e := range b.Errors {
		if e.Category != "OBJECT_NOT_FOUND" && e.Category != "NOT_FOUND" && e.Code != "404" {
			return errRequest
		}
	}
	return nil
}

func ids(in []string) []readID {
	out := make([]readID, len(in))
	for i, id := range in {
		out[i] = readID{ID: id}
	}
	return out
}

// batch walks only records whose numeric IDs were explicitly requested. A multi-ID request-level 404
// is not evidence that one record is gone; only an entry-level 404 or a singleton 404 skips a record.
func (p *pass) batch(ctx context.Context, kind string, keys, props, history []string, visit func(object) error) error {
	for chunk := range slices.Chunk(keys, batchSize) {
		var reply struct {
			batchStatus
			Results []object `json:"results"`
		}
		in := batchInput{Inputs: ids(chunk), Properties: props, History: history}
		err := p.post(ctx, objects+kind+"/batch/read", kind, in, &reply)
		if errors.Is(err, errMissing) && len(chunk) == 1 {
			continue
		}
		if err != nil {
			return err
		}
		if err := reply.check(); err != nil {
			return err
		}
		if reply.Results == nil && len(reply.Errors) == 0 || len(reply.Results)+len(reply.Errors) == 0 {
			return errBadReply
		}
		seen := map[string]bool{}
		for _, o := range reply.Results {
			if !slices.Contains(chunk, o.ID) || seen[o.ID] {
				return errBadReply
			}
			seen[o.ID] = true
			if !o.Archived {
				if err := visit(o); err != nil {
					return err
				}
			}
		}
		if len(seen) != len(chunk) && len(reply.Errors) == 0 {
			return errBadReply
		}
	}
	return nil
}
