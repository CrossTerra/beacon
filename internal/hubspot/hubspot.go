// Package hubspot reads CRM changes for one owner in one HubSpot portal. It has no write methods.
package hubspot

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/limited"
	"github.com/CrossTerra/beacon/internal/source"
)

const FieldTitle = "title"

var fields = []string{"object_type", "object_id", "url", "pipeline", "stage", "from_stage", "to_stage", "task_type",
	"property", "property_name", "from_value", "to_value", "email_type", FieldTitle}
var stateFields = []string{"owner", "pipeline", "stage", "closed", "ticket_state", "status", "due", "priority",
	"properties", "state", "sent", "delivered", "opened", "clicked", "bounced", "unsubscribed"}

const identityPrefix = "hubspot:owner:"

type Options struct {
	Name, Portal, Account, Identity string
	Objects                         []string
	Properties                      []config.HubSpotProperty
	UpcomingDays                    int
	Log                             func(code string)
	Token                           func() (keychain.Secret, error)
	HTTP                            *http.Client
	Now                             func() time.Time
	Sleep                           func(context.Context, time.Duration) error
	Pacer                           *Pacer
}

type Source struct {
	name, portal, account, ownerID string
	kinds                          []string
	properties                     []config.HubSpotProperty
	upcomingDays                   int
	log                            func(string)
	token                          func() (keychain.Secret, error)
	http                           *limited.Client
	pacer                          *Pacer
	titles                         func(source.Item) bool
}

func ownerID(identity string) string {
	if config.ValidHubSpotIdentity(identity) {
		return strings.TrimPrefix(identity, identityPrefix)
	}
	return ""
}

// New configures the source without reading its credential.
func New(o Options) (*Source, error) {
	if o.Name == "" {
		o.Name = "hubspot"
	}
	if o.Name != "hubspot" {
		return nil, errors.New("hubspot: the source name must be hubspot to match its fixed event keys")
	}
	if err := config.ValidateHubSpot(o.Portal, o.Account, o.Objects, o.Properties, o.UpcomingDays); err != nil {
		return nil, err
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Pacer == nil {
		o.Pacer = new(Pacer)
	}
	if o.Objects == nil {
		o.Objects = objectKinds
	}
	if o.UpcomingDays == 0 {
		o.UpcomingDays = config.HubSpotDefaultUpcomingDays
	}
	s := &Source{name: o.Name, portal: o.Portal, account: o.Account, ownerID: ownerID(o.Identity),
		kinds: slices.Clone(o.Objects), properties: slices.Clone(o.Properties), upcomingDays: o.UpcomingDays,
		log: o.Log, token: o.Token, pacer: o.Pacer,
		http: &limited.Client{Now: o.Now, Sleep: o.Sleep}}
	s.SetHTTP(o.HTTP)
	return s, nil
}

func (s *Source) Name() string          { return s.name }
func (s *Source) Fields() []string      { return slices.Clone(fields) }
func (s *Source) StateFields() []string { return slices.Clone(stateFields) }
func (s *Source) Hosts() []string       { return []string{Address} }

// SetHTTP retains the guarded transport and refuses even same-origin redirects.
func (s *Source) SetHTTP(c *http.Client) {
	if c == nil {
		s.http.HTTP = nil
		return
	}
	copy := *c
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s.http.HTTP = &copy
}

// SetTitles supplies the item-level, rule-based gate for CRM titles and marketing email names.
func (s *Source) SetTitles(want func(source.Item) bool) { s.titles = want }

type owner struct {
	ID       string     `json:"id"`
	User     wireString `json:"userId"`
	Email    string     `json:"email"`
	Archived bool       `json:"archived"`
}

func (o *owner) UnmarshalJSON(data []byte) error {
	type fields owner
	reply := struct {
		*fields
		User json.RawMessage `json:"userId"`
	}{fields: (*fields)(o)}
	if err := json.Unmarshal(data, &reply); err != nil {
		return err
	}
	// Attribution is optional. Leave an unusable user ID absent; identity checks still require a valid ID.
	o.User = ""
	if len(reply.User) != 0 {
		_ = o.User.UnmarshalJSON(reply.User)
	}
	return nil
}

func (p *pass) checkPortal(ctx context.Context) error {
	var reply struct {
		ID     wireString `json:"portalId"`
		Domain string     `json:"uiDomain"`
		Zone   string     `json:"timeZone"`
	}
	if err := p.get(ctx, details, "", &reply); err != nil {
		return err
	}
	if string(reply.ID) != p.s.portal {
		return source.ErrIdentity
	}
	p.domain = hubspotDomain(reply.Domain)
	if reply.Zone != "" && reply.Zone != "Local" {
		p.zone, _ = time.LoadLocation(reply.Zone)
	}
	p.s.pacer.setZone(p.zone)
	return nil
}

func (p *pass) getOwner(ctx context.Context, id string) (owner, error) {
	if o, ok := p.owners[id]; ok {
		return o, nil
	}
	var o owner
	if err := p.get(ctx, owners+"/"+id, "crm.objects.owners.read", &o); err != nil {
		return owner{}, err
	}
	if o.ID != id {
		return owner{}, source.ErrIdentity
	}
	p.owners[id] = o
	return o, nil
}

func (s *Source) newPass(secret keychain.Secret) *pass {
	return &pass{s: s, secret: secret, started: s.http.Now(), stages: map[string]pipelines{}, owners: map[string]owner{}}
}

// VerifySetup verifies the portal, resolves one active owner, and checks that the selected read routes
// can be used. Probe searches request only IDs and cannot match a real record. Nothing is stored here.
func (s *Source) VerifySetup(ctx context.Context, secret keychain.Secret) (string, error) {
	if s.http.HTTP == nil {
		return "", errRequest
	}
	if err := keychain.HubSpotServiceKey(secret); err != nil {
		return "", err
	}
	p := s.newPass(secret)
	p.setup = true
	if err := p.checkPortal(ctx); err != nil {
		return "", err
	}
	q := url.Values{"email": {s.account}}
	var reply struct {
		Results []owner `json:"results"`
		Paging  paging  `json:"paging"`
	}
	if err := p.get(ctx, owners+"?"+q.Encode(), "crm.objects.owners.read", &reply); err != nil {
		return "", err
	}
	if reply.Paging.Next.After != "" {
		return "", source.ErrIdentity
	}
	var active string
	for _, o := range reply.Results {
		if o.Archived {
			continue
		}
		if active != "" || !numericID.MatchString(o.ID) || !numericID.MatchString(string(o.User)) || !strings.EqualFold(o.Email, s.account) {
			return "", source.ErrIdentity
		}
		active = o.ID
	}
	if active == "" {
		return "", source.ErrIdentity
	}
	if err := p.readTrackers(ctx); err != nil {
		return "", err
	}
	for _, kind := range objectKinds {
		in := searchInput{Properties: []string{objectID}, Sorts: []string{modified(kind)}, Limit: 1,
			Groups: []filterGroup{{Filters: []filter{is(objectID, "EQ", "0")}}}}
		var result searchReply
		if err := p.post(ctx, objects+kind+"/search", kind, in, &result); err != nil {
			return "", err
		}
		if result.Results == nil || len(result.Results) != 0 || result.Paging.Next.After != "" {
			return "", errBadReply
		}
	}
	// Pipeline scopes may differ from search scopes, so test these reads as well.
	for _, kind := range []string{"deals", "tickets"} {
		if err := p.readPipelines(ctx, kind); err != nil {
			return "", err
		}
	}
	if slices.Contains(s.kinds, "marketing_emails") {
		if _, err := p.listEmails(ctx, p.observed(), 1, ""); err != nil {
			return "", err
		}
	}
	return active, ctx.Err()
}

// Collect returns no items or progress on error, including an interrupted pass.
func (s *Source) Collect(ctx context.Context, cursor []byte) (source.Collected, error) {
	var empty source.Collected
	if s.ownerID == "" {
		return empty, source.ErrIdentity
	}
	if s.token == nil || s.http.HTTP == nil {
		return empty, errRequest
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	first := len(cursor) == 0
	stored, emailState, err := s.readCursor(cursor)
	if err != nil {
		return empty, err
	}
	secret, err := s.token()
	if err != nil || keychain.HubSpotServiceKey(secret) != nil {
		secret.Clear()
		return empty, source.ErrUnauthorized
	}
	defer secret.Clear()
	p := s.newPass(secret)
	if err := p.checkPortal(ctx); err != nil {
		return empty, err
	}
	p.owner, err = p.getOwner(ctx, s.ownerID)
	if errors.Is(err, errMissing) || err == nil && (p.owner.Archived || !numericID.MatchString(string(p.owner.User)) || !strings.EqualFold(p.owner.Email, s.account)) {
		return empty, source.ErrIdentity
	}
	if err != nil {
		return empty, err
	}
	if err := p.readTrackers(ctx); err != nil {
		return empty, err
	}
	start := stored.Add(-source.Lookback)
	if first {
		start = p.observed().AddDate(0, 0, -7)
	}
	var items []source.Item
	kinds := slices.Clone(s.kinds)
	for _, kind := range []string{"contacts", "companies"} {
		if len(p.trackers[kind]) != 0 && !slices.Contains(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	for _, kind := range kinds {
		switch kind {
		case "marketing_emails":
			var got []source.Item
			got, err = p.emailItems(ctx, start, first, &emailState)
			items = append(items, got...)
		case "notes":
			var notes []source.Item
			notes, err = p.mentions(ctx, start)
			items = append(items, notes...)
		default:
			var got []source.Item
			got, err = p.recordItems(ctx, kind, start, first)
			items = append(items, got...)
		}
		if err != nil {
			return empty, err
		}
	}
	if err := p.addTitles(ctx, items); err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	var stamps []time.Time
	if p.clock.First().IsZero() {
		for _, item := range items {
			if !item.OccurredAt.After(p.started.Add(source.DateSkew)) {
				stamps = append(stamps, item.OccurredAt)
			}
		}
	}
	next, err := p.clock.Next(stored, p.started, stamps)
	if err != nil {
		return empty, err
	}
	if slices.Contains(s.kinds, "marketing_emails") {
		next, err = json.Marshal(emailCursor{Portal: s.portal, Stamp: string(next), Email: emailState})
		if err != nil {
			return empty, source.ErrClock
		}
	}
	slices.SortStableFunc(items, func(a, b source.Item) int {
		if n := a.OccurredAt.Compare(b.OccurredAt); n != 0 {
			return n
		}
		return compareItemKeys(a, b)
	})
	return source.Collected{Items: items, Next: next}, nil
}

func (p *pass) observed() time.Time {
	if t := p.clock.First(); !t.IsZero() {
		return t
	}
	return p.started.UTC()
}

func (p *pass) localZone() *time.Location {
	if p.zone != nil {
		return p.zone
	}
	return time.UTC
}
