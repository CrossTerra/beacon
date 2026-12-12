package hubspot

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/source"
)

type tracker struct {
	name, label, kind string
	options           map[string]string
}

func (p *pass) readTrackers(ctx context.Context) error {
	p.trackers = make(map[string][]tracker)
	for _, prop := range p.s.properties {
		var def struct {
			Name, Label, Type string
			Options           []struct{ Value, Label string }
		}
		scopes := "crm.schemas." + prop.Object + ".read, crm.objects." + prop.Object + ".read"
		if err := p.get(ctx, properties+prop.Object+"/"+prop.Name, scopes, &def); err != nil {
			return err
		}
		if def.Type != "enumeration" && def.Type != "date" && def.Type != "datetime" {
			return errPropertyType
		}
		if def.Name != prop.Name {
			return errBadReply
		}
		t := tracker{name: prop.Name, label: label(def.Label), kind: def.Type}
		if t.label == "" {
			t.label = t.name
		}
		if !t.date() {
			t.options = make(map[string]string, len(def.Options))
			for _, opt := range def.Options {
				t.options[opt.Value] = label(opt.Label)
			}
		}
		p.trackers[prop.Object] = append(p.trackers[prop.Object], t)
	}
	return nil
}

func (t tracker) date() bool { return t.kind == "date" || t.kind == "datetime" }

func (p *pass) today() time.Time {
	now := p.observed().In(p.localZone())
	return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
}

// Date-only values name a day regardless of time zone. Datetimes use the day in the portal zone.
func (t tracker) day(v string, zone *time.Location) time.Time {
	if d, err := time.ParseInLocation(time.DateOnly, v, zone); err == nil {
		return d
	}
	d := stamp(v)
	if d.IsZero() || d.Year() > 9999 {
		return time.Time{}
	}
	if t.kind == "datetime" {
		d = d.In(zone)
	}
	return time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, zone)
}

func (t tracker) display(v string, zone *time.Location) string {
	if v == "" {
		return ""
	}
	if t.date() {
		if day := t.day(v, zone); !day.IsZero() {
			return day.Format(time.DateOnly)
		}
		return ""
	}
	if name := t.options[v]; name != "" {
		return name
	}
	// Multiple-checkbox values use semicolons. Unrecognized values are internal option values.
	parts := strings.Split(v, ";")
	for i, part := range parts {
		if name := t.options[part]; name != "" {
			parts[i] = name
		} else {
			parts[i] = label(part)
		}
	}
	return strings.Join(parts, ";")
}

func (p *pass) propertyChanges(kind string, o object, trackers []tracker, floor time.Time, first bool) ([]source.Item, string, error) {
	var items []source.Item
	var values []string
	base := p.record(kind, o)
	for _, t := range trackers {
		raw := o.Properties[t.name]
		v := label(raw)
		if t.date() {
			v = t.display(raw, p.localZone())
		}
		if raw == "" || v != "" {
			values = append(values, t.name+"="+v)
		}
		history := o.History[t.name]
		if first {
			today := p.today()
			day := t.day(raw, p.localZone())
			if day.IsZero() || day.Before(today) || day.After(today.AddDate(0, 0, p.s.upcomingDays)) || len(history) == 0 {
				continue
			}
			last := slices.MaxFunc(history, func(a, b change) int { return a.At.Compare(b.At) })
			if latest, ok := firstAssignment(history, last.Value); ok && !latest.At.After(p.observed()) && t.display(latest.Value, p.localZone()) == v {
				items = append(items, p.propertyEvent(base, t, latest, ""))
			}
			continue
		}
		steps, err := chronological(history, floor)
		if err != nil {
			return nil, "", err
		}
		var previous historyStep
		for _, step := range steps {
			from := t.display(previous.Value, p.localZone())
			if previous.tiedValues != nil {
				from = ""
			}
			if !step.silent && !step.At.After(p.observed()) &&
				(!t.date() || !previous.isValue(step.Value) && (step.Value == "" || !t.day(step.Value, p.localZone()).IsZero())) {
				items = append(items, p.propertyEvent(base, t, step.change, from))
			}
			previous = step
		}
	}
	slices.Sort(values)
	return items, strings.Join(values, ","), nil
}

func (p *pass) propertyEvent(base source.Item, t tracker, ch change, from string) source.Item {
	to := t.display(ch.Value, p.localZone())
	kind, title := "property_changed", t.label+": "+from+" → "+to
	if t.date() {
		kind, title = "date_changed", t.label+" cleared"
		if to != "" {
			title = t.label + " set to " + to
			due := t.day(ch.Value, p.localZone()).AddDate(0, 0, 1).Add(-time.Millisecond)
			base.DueAt = &due
		}
	}
	it := p.event(kind, title, base, ch, true)
	it.Key, it.Version = source.FitKey(it.Subject+":prop:"+t.name+":"+it.Version, it.Version)
	it.Fields = copyFields(base.Fields)
	it.Fields["property"], it.Fields["property_name"] = t.label, t.name
	it.Fields["from_value"], it.Fields["to_value"] = from, to
	return it
}
