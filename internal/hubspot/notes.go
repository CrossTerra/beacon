package hubspot

import (
	"context"
	"encoding/xml"
	"errors"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/source"
)

// hasMention recognizes only a span with the explicit HubSpot marker and an exact owner ID. Never infer
// a mention from an @name or any text. The HTML shape is provisional: this intentionally fails closed.
func hasMention(body, id string) bool {
	d := xml.NewDecoder(strings.NewReader(body))
	d.Strict = false
	d.AutoClose = xml.HTMLAutoClose
	d.Entity = xml.HTMLEntity
	var ignored []string
	for {
		tok, err := d.Token()
		if err != nil {
			return false
		}
		switch e := tok.(type) {
		case xml.StartElement:
			tag := strings.ToLower(e.Name.Local)
			switch tag {
			case "script", "style", "textarea", "title", "template", "code", "pre", "xmp", "iframe", "noscript":
				ignored = append(ignored, tag)
			}
			if len(ignored) != 0 || e.Name.Space != "" || tag != "span" {
				continue
			}
			var marker, owner string
			markers, owners := 0, 0
			for _, a := range e.Attr {
				if a.Name.Space != "" {
					continue
				}
				switch strings.ToLower(a.Name.Local) {
				case "data-at-mention":
					markers++
					marker = a.Value
				case "data-owner-id":
					owners++
					owner = a.Value
				}
			}
			if markers == 1 && (marker == id && owners == 0 ||
				owners == 1 && owner == id && (marker == "" || marker == "true" || marker == "data-at-mention")) {
				return true
			}
		case xml.EndElement:
			if n := len(ignored); n > 0 && ignored[n-1] == strings.ToLower(e.Name.Local) {
				ignored = ignored[:n-1]
			}
		}
	}
}

type noteHit struct {
	at       time.Time
	authorID string
}

type association struct{ kind, id string }

func (p *pass) mentions(ctx context.Context, floor time.Time) ([]source.Item, error) {
	hits := map[string]noteHit{}
	prop := modified("notes")
	if err := p.search(ctx, "notes", []string{ownerProperty, noteBody}, []filter{is(prop, "GTE", number(floor.UnixMilli()))}, func(o object) error {
		author := o.Properties[ownerProperty]
		if author == p.owner.ID {
			return nil
		}
		at := stamp(o.Properties[prop])
		if at.IsZero() {
			at = o.Updated
		}
		if !at.Before(floor) && hasMention(o.Properties[noteBody], p.owner.ID) {
			hits[o.ID] = noteHit{at: at, authorID: author}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	// From here on only matching IDs, modification times and author IDs remain, never note text.
	keys := sortedIDs(hits)
	refs := map[string][]association{}
	for _, kind := range associationKinds {
		byNote, err := p.associations(ctx, kind, keys)
		if err != nil {
			return nil, err
		}
		for note, links := range byNote {
			for _, linked := range sortedIDs(links) {
				refs[note] = append(refs[note], association{kind, linked})
			}
		}
	}
	var items []source.Item
	for _, id := range keys {
		hit := hits[id]
		var actor string
		if numericID.MatchString(hit.authorID) {
			author, err := p.getOwner(ctx, hit.authorID)
			if err != nil && !errors.Is(err, errMissing) {
				return nil, err
			}
			if !author.Archived && numericID.MatchString(string(author.User)) {
				if author.User == p.owner.User {
					continue
				}
				actor = "hubspot:user:" + string(author.User)
			}
		}
		kind, record := "notes", id
		var references []string
		for i, a := range refs[id] {
			if i == 0 {
				kind, record = a.kind, a.id
			} else {
				references = append(references, p.subject(a.kind, a.id))
			}
		}
		it := p.record(kind, object{ID: record})
		it.Type, it.EventTitle, it.OccurredAt = "mentioned", "Mentioned", hit.at
		it.Actor, it.Addressed, it.References = actor, true, references
		it.Key, it.Version = source.FitKey("hubspot:"+p.s.portal+":mention:"+id, id)
		it.Native = "hubspot:note:" + id
		stamp := p.observed()
		it.ObservedAt = &stamp
		items = append(items, it)
	}
	return items, nil
}

func (p *pass) associations(ctx context.Context, kind string, keys []string) (map[string]map[string]bool, error) {
	out := map[string]map[string]bool{}
	seen := map[readID]bool{}
	for queue := ids(keys); len(queue) > 0; {
		chunk := queue[:min(len(queue), batchSize)]
		queue = queue[len(chunk):]
		var reply struct {
			batchStatus
			Results []struct {
				From struct {
					ID wireString `json:"id"`
				} `json:"from"`
				To []struct {
					ID wireString `json:"toObjectId"`
				} `json:"to"`
				Paging paging `json:"paging"`
			} `json:"results"`
		}
		input := map[string]bool{}
		for _, id := range chunk {
			if seen[id] || input[id.ID] {
				return nil, errBadReply
			}
			seen[id], input[id.ID] = true, true
		}
		err := p.post(ctx, assoc+kind+"/batch/read", kind, batchInput{Inputs: chunk}, &reply)
		if errors.Is(err, errMissing) && len(chunk) == 1 {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err := reply.check(); err != nil {
			return nil, err
		}
		if reply.Results == nil && len(reply.Errors) == 0 {
			return nil, errBadReply
		}
		for _, result := range reply.Results {
			id := string(result.From.ID)
			if !input[id] {
				return nil, errBadReply
			}
			delete(input, id)
			if out[id] == nil {
				out[id] = map[string]bool{}
			}
			for _, to := range result.To {
				if !numericID.MatchString(string(to.ID)) {
					return nil, errBadReply
				}
				out[id][string(to.ID)] = true
			}
			if after := string(result.Paging.Next.After); after != "" {
				if len(after) > 256 || strings.ContainsAny(after, "\r\n\x00") {
					return nil, errBadReply
				}
				queue = append(queue, readID{ID: id, After: after})
			}
		}
	}
	return out, nil
}
