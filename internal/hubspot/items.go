package hubspot

import (
	"context"
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/CrossTerra/beacon/internal/source"
)

const (
	taskDue    = "hs_timestamp"
	taskStatus = "hs_task_status"
)

type spec struct {
	typeID, singular, pipeline, stage, priority string
	title                                       []string
}

var specs = map[string]spec{
	"deals":     {"0-3", "deal", "pipeline", "dealstage", "", []string{"dealname"}},
	"tickets":   {"0-5", "ticket", "hs_pipeline", "hs_pipeline_stage", "hs_ticket_priority", []string{"subject"}},
	"tasks":     {"0-27", "task", "", "", "hs_task_priority", []string{"hs_task_subject"}},
	"contacts":  {"0-1", "contact", "", "", "", []string{"firstname", "lastname"}},
	"companies": {"0-2", "company", "", "", "", []string{"name"}},
	"notes":     {"", "note", "", "", "", nil},
}

var uiHost = regexp.MustCompile(`^app(?:-[a-z0-9]+)?\.hubspot\.com$`)

func hubspotDomain(s string) string {
	if uiHost.MatchString(s) {
		return s
	}
	return ""
}

func (p *pass) subject(kind, id string) string {
	return "hubspot:" + p.s.portal + ":" + specs[kind].singular + ":" + id
}

func (p *pass) recordURL(kind, id, raw string) string {
	sp := specs[kind]
	if sp.typeID == "" {
		return ""
	}
	base := "/contacts/" + p.s.portal
	path := base + "/record/" + sp.typeID + "/" + id
	if u, err := url.Parse(raw); err == nil && u.Scheme == "https" && u.User == nil && hubspotDomain(u.Host) != "" &&
		(u.Path == path || u.Path == base+"/"+sp.singular+"/"+id) && u.EscapedPath() == u.Path {
		// A provider URL is link data, never a destination for the HTTP client. Do not copy query or fragment text.
		return "https://" + u.Host + u.Path
	}
	if p.domain != "" {
		return "https://" + p.domain + path
	}
	return ""
}

type stage struct{ label, state string }
type stageKey struct{ pipeline, id string }
type pipelines struct {
	labels map[string]string
	stages map[stageKey]stage
}

func (p *pass) readPipelines(ctx context.Context, kind string) error {
	if _, ok := p.stages[kind]; ok {
		return nil
	}
	var reply struct {
		Results []struct {
			ID, Label string
			Archived  bool
			Stages    []struct {
				ID, Label string
				Archived  bool
				Metadata  struct {
					Closed      scalar `json:"isClosed"`
					Probability scalar `json:"probability"`
					TicketState string `json:"ticketState"`
				}
			}
		} `json:"results"`
	}
	if err := p.get(ctx, pipes+kind, "crm.objects."+kind+".read", &reply); err != nil {
		return err
	}
	if reply.Results == nil {
		return errBadReply
	}
	ps := pipelines{labels: map[string]string{}, stages: map[stageKey]stage{}}
	for _, pipe := range reply.Results {
		if pipe.Archived || pipe.ID == "" {
			continue
		}
		ps.labels[pipe.ID] = label(pipe.Label)
		for _, entry := range pipe.Stages {
			if entry.Archived || entry.ID == "" {
				continue
			}
			st := stage{label: label(entry.Label)}
			if kind == "tickets" {
				switch entry.Metadata.TicketState {
				case "OPEN", "CLOSED":
					st.state = strings.ToLower(entry.Metadata.TicketState)
				}
			} else {
				switch entry.Metadata.Closed {
				case "false":
					st.state = "open"
				case "true":
					if probability, err := strconv.ParseFloat(string(entry.Metadata.Probability), 64); err == nil {
						switch probability {
						case 1:
							st.state = "won"
						case 0:
							st.state = "lost"
						}
					}
				}
			}
			ps.stages[stageKey{pipe.ID, entry.ID}] = st
		}
	}
	p.stages[kind] = ps
	return nil
}

// scalar supports the boolean/numeric metadata that the pipelines API also represents as strings.
type scalar string

func (s *scalar) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var v string
		if json.Unmarshal(b, &v) != nil {
			return errBadReply
		}
		*s = scalar(v)
		return nil
	}
	*s = scalar(b)
	return nil
}

func label(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

func (ps pipelines) stageLabel(pipeline, id string) string {
	if st := ps.stages[stageKey{pipeline, id}]; st.label != "" {
		return st.label
	}
	// A move may cross pipelines. Fall back to the ID only when its label is unambiguous across pipelines.
	var found string
	for k, st := range ps.stages {
		if k.id == id && st.label != "" {
			if found != "" && found != st.label {
				return "Unknown stage"
			}
			found = st.label
		}
	}
	if found == "" {
		return "Unknown stage"
	}
	return found
}

func (p *pass) recordItems(ctx context.Context, kind string, floor time.Time, first bool) ([]source.Item, error) {
	sp := specs[kind]
	trackers := p.trackers[kind]
	if first {
		var dates []tracker
		for _, t := range trackers {
			if t.date() {
				dates = append(dates, t)
			}
		}
		trackers = dates
	}
	if first && sp.stage == "" && kind != "tasks" && len(trackers) == 0 {
		return nil, nil
	}
	if sp.stage != "" {
		if err := p.readPipelines(ctx, kind); err != nil {
			return nil, err
		}
	}
	var owned []string
	ownedSet := map[string]bool{}
	if sp.stage != "" || kind == "tasks" || len(trackers) != 0 {
		f := []filter{is(ownerProperty, "EQ", p.owner.ID)}
		if !first {
			f = append(f, is(modified(kind), "GTE", number(floor.UnixMilli())))
		}
		find := func(f []filter) error {
			return p.search(ctx, kind, []string{ownerProperty}, f, func(o object) error {
				if o.Properties[ownerProperty] == p.owner.ID && !ownedSet[o.ID] {
					owned = append(owned, o.ID)
					ownedSet[o.ID] = true
				}
				return nil
			})
		}
		if first && sp.stage != "" {
			opens := map[string]bool{}
			for key, st := range p.stages[kind].stages {
				if st.state == "open" {
					opens[key.id] = true
				}
			}
			stageIDs := slices.Sorted(maps.Keys(opens))
			// Keep well below the search body limit, including with many custom pipelines.
			for group := range slices.Chunk(stageIDs, 30) {
				if err := find(append(f, filter{Property: sp.stage, Op: "IN", Values: group})); err != nil {
					return nil, err
				}
			}
		} else if first && len(trackers) != 0 {
			today := p.today()
			for _, t := range trackers {
				lo := today
				if t.kind == "date" { // HubSpot dates without a time use midnight UTC on the named day.
					lo = time.Date(today.Year(), today.Month(), today.Day(), 0, 0, 0, 0, time.UTC)
				}
				hi := lo.AddDate(0, 0, p.s.upcomingDays+1)
				if err := find(append(slices.Clone(f), is(t.name, "GTE", number(lo.UnixMilli())), is(t.name, "LT", number(hi.UnixMilli())))); err != nil {
					return nil, err
				}
			}
		} else {
			if first {
				f = append(f, is(taskStatus, "NEQ", "COMPLETED"))
			}
			if err := find(f); err != nil {
				return nil, err
			}
		}
	}
	var other []string
	trackOnly := !slices.Contains(p.s.kinds, kind)
	if !first && kind != "tasks" && !trackOnly {
		// Do not fetch titles, pipeline/stage or task metadata across the account. The broad reassignment scan
		// requests only the owner along with the IDs and timestamp needed to page it.
		if err := p.search(ctx, kind, []string{ownerProperty}, []filter{is(assignedDate, "GTE", number(floor.UnixMilli()))}, func(o object) error {
			if !ownedSet[o.ID] {
				other = append(other, o.ID)
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	var items []source.Item
	read := func(keys, props, history []string, detailed bool) error {
		return p.batch(ctx, kind, keys, props, history, func(o object) error {
			if o.Properties == nil {
				return errBadReply
			}
			contactOrCompany := kind == "contacts" || kind == "companies"
			var tracked []source.Item
			var snapshot string
			if detailed && o.Properties[ownerProperty] == p.owner.ID && len(trackers) != 0 {
				var err error
				tracked, snapshot, err = p.propertyChanges(kind, o, trackers, floor, first)
				if err != nil {
					return err
				}
			}
			if !trackOnly && !(first && contactOrCompany) {
				got, err := p.changes(kind, o, floor, first, detailed)
				if err != nil {
					return err
				}
				tracked = append(tracked, got...)
			}
			if snapshot != "" {
				for _, it := range tracked {
					it.State["properties"] = snapshot
				}
			}
			items = append(items, tracked...)
			return nil
		})
	}
	base := []string{ownerProperty}
	history := []string{ownerProperty}
	if err := read(other, base, history, false); err != nil {
		return nil, err
	}
	if sp.stage != "" {
		base = append(base, sp.pipeline, sp.stage)
		if !first {
			history = append(history, sp.stage)
		}
	}
	if sp.priority != "" {
		base = append(base, sp.priority)
	}
	if kind == "tasks" {
		base = append(base, taskDue, taskStatus, "hs_task_type")
		if !first {
			history = append(history, taskDue, taskStatus)
		}
	}
	if first && len(trackers) != 0 || trackOnly {
		history = nil // No ownership events on a first contact/company pass or a tracking-only kind.
	}
	for _, t := range trackers {
		if !slices.Contains(base, t.name) {
			base = append(base, t.name)
		}
		if !slices.Contains(history, t.name) {
			history = append(history, t.name)
		}
	}
	if err := read(owned, base, history, true); err != nil {
		return nil, err
	}
	return items, nil
}

// Record and note IDs are decimal without leading zeros and may exceed int64.
func compareIDs(a, b string) int {
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}

func sortedIDs[V any](m map[string]V) []string {
	return slices.SortedFunc(maps.Keys(m), compareIDs)
}

func compareItemKeys(a, b source.Item) int {
	keyObject := func(it source.Item) (kind, id string) {
		if it.Type == "mentioned" {
			return "mention", it.Version // the key names the note, not the associated subject
		}
		return it.Fields["object_type"], it.Fields["object_id"]
	}
	ak, aid := keyObject(a)
	bk, bid := keyObject(b)
	if n := strings.Compare(ak, bk); n != 0 {
		return n
	}
	if n := compareIDs(aid, bid); n != 0 {
		return n
	}
	return strings.Compare(a.Key, b.Key)
}

func (p *pass) record(kind string, o object) source.Item {
	it := source.Item{Source: p.s.name, Subject: p.subject(kind, o.ID), State: map[string]string{}, Fields: map[string]string{
		"object_id": o.ID, "object_type": specs[kind].singular,
	}}
	if link := p.recordURL(kind, o.ID, o.URL); link != "" {
		it.Fields["url"] = link
	}
	if id := o.Properties[ownerProperty]; numericID.MatchString(id) {
		it.State["owner"] = identityPrefix + id
	}
	return it
}

func (p *pass) describe(kind string, o object, base *source.Item) {
	sp := specs[kind]
	if sp.stage != "" {
		ps := p.stages[kind]
		pipe := o.Properties[sp.pipeline]
		if pipeline := ps.labels[pipe]; pipeline != "" {
			base.Fields["pipeline"], base.State["pipeline"] = pipeline, pipeline
		}
		st := ps.stages[stageKey{pipe, o.Properties[sp.stage]}]
		if st.label != "" {
			base.Fields["stage"], base.State["stage"] = st.label, st.label
		}
		if st.state != "" {
			key := "closed"
			if kind == "tickets" {
				key = "ticket_state"
			}
			base.State[key] = st.state
		}
	}
	switch o.Properties[sp.priority] {
	case "HIGH", "MEDIUM", "LOW":
		base.Priority = strings.ToLower(o.Properties[sp.priority])
	}
	if kind == "tasks" {
		if status := o.Properties[taskStatus]; status != "" {
			base.State["status"] = status
		}
		if due := stamp(o.Properties[taskDue]); !due.IsZero() {
			base.DueAt = &due
			base.State["due"] = due.In(p.localZone()).Format(time.DateOnly)
		}
		if base.Priority != "" {
			base.State["priority"] = base.Priority
		}
		if taskType := o.Properties["hs_task_type"]; taskType != "" {
			base.Fields["task_type"] = taskType
		}
	}
}

func (p *pass) event(event, title string, base source.Item, ch change, addressed bool) source.Item {
	base.Type, base.EventTitle, base.OccurredAt = event, title, ch.At.UTC()
	if who := string(ch.User); numericID.MatchString(who) {
		base.Actor = "hubspot:user:" + who
		base.Own = ch.User == p.owner.User
	}
	base.Addressed = addressed && !base.Own
	stamp := p.observed()
	base.ObservedAt = &stamp
	v := number(ch.At.UnixMilli())
	base.Key, base.Version = source.FitKey(base.Subject+":"+event+":"+v, v)
	return base
}

type historyStep struct {
	change
	silent     bool                // from before the window, or tied values that cannot produce a millisecond event key
	tiedValues map[string]struct{} // nil when every entry agrees on the value
}

func (s historyStep) isValue(value string) bool { return s.tiedValues == nil && s.Value == value }

func (s historyStep) couldBeValue(value string) bool {
	if s.tiedValues == nil {
		return s.Value == value
	}
	_, ok := s.tiedValues[value]
	return ok
}

// chronological keeps one step per in-window millisecond and at most one baseline millisecond before
// the window. Different values at one millisecond cannot produce an event, but remain candidates for
// the previous value of the next step. If only the updating users disagree, omit the actor.
func chronological(in []change, floor time.Time) ([]historyStep, error) {
	in = slices.Clone(in)
	slices.SortStableFunc(in, func(a, b change) int { return a.At.Compare(b.At) })
	if len(in) > 0 && in[0].At.IsZero() {
		return nil, errBadReply
	}
	start, _ := slices.BinarySearchFunc(in, floor, func(ch change, t time.Time) int { return ch.At.Compare(t) })
	if start > 0 {
		// Include the entire last prior millisecond, but no older groups.
		start--
		for start > 0 && in[start-1].At.UnixMilli() == in[start].At.UnixMilli() {
			start--
		}
	}
	var out []historyStep
	for i := start; i < len(in); {
		end := i + 1
		for end < len(in) && in[end].At.UnixMilli() == in[i].At.UnixMilli() {
			end++
		}
		last := in[end-1]
		step := historyStep{change: last, silent: last.At.Before(floor)}
		for _, ch := range in[i : end-1] {
			if ch.Value != last.Value {
				if step.tiedValues == nil {
					step.tiedValues = map[string]struct{}{last.Value: {}}
				}
				step.tiedValues[ch.Value] = struct{}{}
				step.silent = true
			}
			if ch.User != last.User {
				step.User = ""
			}
		}
		out = append(out, step)
		i = end
	}
	return out, nil
}

// firstAssignment needs only the latest assignment marker. Entries at that millisecond must agree on
// the owner, but a disagreement about the updating user only withholds attribution.
func firstAssignment(in []change, owner string) (change, bool) {
	var latest change
	for _, ch := range in {
		if ch.At.After(latest.At) {
			latest = ch
		}
	}
	if latest.At.IsZero() || latest.Value != owner {
		return change{}, false
	}
	for _, ch := range in {
		if ch.At.UnixMilli() != latest.At.UnixMilli() {
			continue
		}
		if ch.Value != owner {
			return change{}, false
		}
		if ch.User != latest.User {
			latest.User = ""
		}
	}
	return latest, true
}

func (p *pass) changes(kind string, o object, floor time.Time, first, detailed bool) ([]source.Item, error) {
	base := p.record(kind, o)
	owned := o.Properties[ownerProperty] == p.owner.ID
	if detailed && owned {
		p.describe(kind, o, &base)
	}
	if first && (!owned || kind == "tasks" && (base.State["status"] == "COMPLETED" || base.State["status"] == "") ||
		kind == "deals" && base.State["closed"] != "open" || kind == "tickets" && base.State["ticket_state"] != "open") {
		return nil, nil
	}
	if first {
		latest, ok := firstAssignment(o.History[ownerProperty], p.owner.ID)
		if !ok {
			// No trustworthy assignment marker; do not invent a version or actor from last modified time.
			return nil, nil
		}
		return []source.Item{p.event("assigned", "Assigned", base, latest, true)}, nil
	}
	hist, err := chronological(o.History[ownerProperty], floor)
	if err != nil {
		return nil, err
	}
	var items []source.Item
	var previous historyStep
	for _, ch := range hist {
		if !ch.silent && !previous.isValue(ch.Value) {
			switch {
			case ch.Value == p.owner.ID:
				items = append(items, p.event("assigned", "Assigned", base, ch.change, true))
			case previous.couldBeValue(p.owner.ID):
				items = append(items, p.event("unassigned", "Unassigned", base, ch.change, false))
			}
		}
		previous = ch
	}
	if !owned || !detailed {
		return items, nil
	}
	sp := specs[kind]
	if sp.stage != "" {
		stages, err := chronological(o.History[sp.stage], floor)
		if err != nil {
			return nil, err
		}
		for i, ch := range stages {
			if i == 0 || ch.silent || ch.Value == "" || stages[i-1].isValue("") || stages[i-1].isValue(ch.Value) {
				continue
			}
			ps := p.stages[kind]
			from := "Unknown stage"
			if prev := stages[i-1]; prev.tiedValues == nil {
				from = ps.stageLabel(o.Properties[sp.pipeline], prev.Value)
			}
			to := ps.stageLabel(o.Properties[sp.pipeline], ch.Value)
			event := "stage_changed"
			if kind == "tickets" {
				event = "status_changed"
			}
			it := p.event(event, from+" → "+to, base, ch.change, true)
			it.Fields = copyFields(base.Fields)
			it.Fields["from_stage"], it.Fields["to_stage"] = from, to
			items = append(items, it)
		}
	}
	if kind == "tasks" {
		more, err := p.taskChanges(o, base, floor)
		return append(items, more...), err
	}
	return items, nil
}

func copyFields(in map[string]string) map[string]string {
	out := make(map[string]string, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (p *pass) taskChanges(o object, base source.Item, floor time.Time) ([]source.Item, error) {
	var items []source.Item
	if !o.Created.IsZero() && !o.Created.Before(floor) {
		ch := change{At: o.Created}
		// Use only updating user evidence at creation time, not the task owner or a later edit.
		ch.User = creationUser(o, ch.At)
		items = append(items, p.event("created", "Task created", base, ch, true))
	}
	for _, prop := range []string{taskDue, taskStatus} {
		history, err := chronological(o.History[prop], floor)
		if err != nil {
			return nil, err
		}
		var previous historyStep
		for _, ch := range history {
			changed := !previous.isValue(ch.Value)
			previous = ch
			if !changed || ch.silent {
				continue
			}
			if prop == taskStatus {
				if ch.Value == "COMPLETED" {
					items = append(items, p.event("completed", "Completed", base, ch.change, false))
				}
				continue
			}
			title := "Due date cleared"
			if ch.Value != "" {
				t := stamp(ch.Value)
				if t.IsZero() {
					continue
				}
				title = "Due date set to " + t.In(p.localZone()).Format(time.DateOnly)
			}
			items = append(items, p.event("due_changed", title, base, ch.change, false))
		}
	}
	return items, nil
}

func creationUser(o object, at time.Time) wireString {
	var user wireString
	for _, prop := range []string{ownerProperty, taskDue, taskStatus} {
		for _, ch := range o.History[prop] {
			if ch.At.UnixMilli() != at.UnixMilli() || !numericID.MatchString(string(ch.User)) {
				continue
			}
			if user != "" && user != ch.User {
				return ""
			}
			user = ch.User
		}
	}
	return user
}

func (p *pass) addTitles(ctx context.Context, items []source.Item) error {
	if p.s.titles == nil {
		return nil
	}
	indices := map[string]map[string][]int{}
	for i, it := range items {
		kind := it.Fields["object_type"] + "s"
		if kind == "companys" {
			kind = "companies"
		}
		if len(specs[kind].title) == 0 || !p.s.titles(it) {
			continue
		}
		if indices[kind] == nil {
			indices[kind] = map[string][]int{}
		}
		id := it.Fields["object_id"]
		indices[kind][id] = append(indices[kind][id], i)
	}
	for _, kind := range objectKinds {
		byID := indices[kind]
		props := specs[kind].title
		if err := p.batch(ctx, kind, sortedIDs(byID), props, nil, func(o object) error {
			var words []string
			for _, prop := range props {
				if v := label(o.Properties[prop]); v != "" {
					words = append(words, v)
				}
			}
			title := strings.Join(words, " ")
			if title != "" {
				for _, idx := range byID[o.ID] {
					it := &items[idx]
					it.Fields = copyFields(it.Fields)
					it.Fields[FieldTitle] = title
					it.Local = &source.Local{Text: map[string]string{FieldTitle: title}}
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}
