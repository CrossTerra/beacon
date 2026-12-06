package github

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/source"
)

// Fields is the source's fixed field list (DEC-6).
var Fields = []string{"repo", "number", "title", "url", "author", "review_state", "body", "base", "head_ref"}

// StateFields is the source's fixed state field list (DEC-28). checks is pass, fail, pending or none. author is the
// pull request's author as an identity, github:user:<login>.
var StateFields = []string{"state", "draft", "head_sha", "review_decision", "mergeable", "checks", "requested_reviewers", "author"}

// Item types (DEC-18).
const (
	TypeOpened               = "opened"
	TypeReady                = "ready"
	TypeReviewRequested      = "review_requested"
	TypeReviewRequestRemoved = "review_request_removed"
	TypeReviewed             = "reviewed"
	TypeCommented            = "commented"
	TypePushed               = "pushed"
	TypeChecksChanged        = "checks_changed"
	TypeMerged               = "merged"
	TypeClosed               = "closed"
	// TypeSnapshot is the pull request's state beside a merge, a close or a check conclusion. Its key names the
	// change it covers, and the runner sends it only when that change is not sent.
	TypeSnapshot = "snapshot"
)

var issueKeyPattern = regexp.MustCompile(`[A-Z][A-Z0-9]+-\d+`)

type ghTeam struct {
	Slug         string `json:"slug"`
	HTMLURL      string `json:"html_url"`
	Organization *struct {
		Login string `json:"login"`
	} `json:"organization"`
}

func (t *ghTeam) key() string {
	if t == nil || t.Slug == "" {
		return ""
	}
	org := ""
	if t.Organization != nil {
		org = t.Organization.Login
	}
	if org == "" {
		org = orgFromTeamURL(t.HTMLURL)
	}
	if org == "" {
		return ""
	}
	return strings.ToLower(org) + "/" + strings.ToLower(t.Slug)
}

func orgFromTeamURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	// github.com/orgs/<org>/teams/<slug>
	if len(parts) >= 4 && parts[0] == "orgs" && parts[2] == "teams" {
		return parts[1]
	}
	return ""
}

type ghUser struct {
	Login string `json:"login"`
	Type  string `json:"type"`
	Email string `json:"email"`
	Date  string `json:"date"`
}

type pull struct {
	ID      int64  `json:"id"`
	Number  int    `json:"number"`
	Title   string `json:"title"`
	HTMLURL string `json:"html_url"`
	State   string `json:"state"`
	Draft   bool   `json:"draft"`
	Merged  bool   `json:"merged"`
	// MergeCommitSHA is the pull request's merge commit, already in the pull request Beacon reads. A merged
	// timeline event's commit_id is the same sha; either is the id an executor records, and neither is looked up.
	MergeCommitSHA string  `json:"merge_commit_sha"`
	User           *ghUser `json:"user"`
	Body           string  `json:"body"`
	Created        string  `json:"created_at"`
	Closed         string  `json:"closed_at"`
	MergedAt       string  `json:"merged_at"`
	Mergeable      *bool   `json:"mergeable"`
	Base           *struct {
		Ref  string `json:"ref"`
		Repo *struct {
			ID       int64  `json:"id"`
			FullName string `json:"full_name"`
		} `json:"repo"`
	} `json:"base"`
	Head *struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	RequestedReviewers []ghUser `json:"requested_reviewers"`
	RequestedTeams     []ghTeam `json:"requested_teams"`
	Assignees          []ghUser `json:"assignees"`
	owner              string
	name               string
}

func (p pull) author() string {
	if p.User == nil {
		return ""
	}
	return p.User.Login
}

// closedSince reports a pull request merged or closed at or after since. A zero since is a first run: open only.
func (p pull) closedSince(since time.Time) bool {
	at, err := parseTime(p.Closed)
	return err == nil && !since.IsZero() && !at.Before(since)
}

func (p pull) headSHA() string {
	if p.Head == nil {
		return ""
	}
	return p.Head.SHA
}

func (p pull) headRef() string {
	if p.Head == nil {
		return ""
	}
	return p.Head.Ref
}

func (p pull) baseRef() string {
	if p.Base == nil {
		return ""
	}
	return p.Base.Ref
}

type timelineEvent struct {
	ID                flexID  `json:"id"`
	Event             string  `json:"event"`
	SHA               string  `json:"sha"`
	CreatedAt         string  `json:"created_at"`
	SubmittedAt       string  `json:"submitted_at"`
	User              *ghUser `json:"user"`
	Actor             *ghUser `json:"actor"`
	State             string  `json:"state"`
	Body              string  `json:"body"`
	ReviewRequester   *ghUser `json:"review_requester"`
	RequestedReviewer *ghUser `json:"requested_reviewer"`
	RequestedTeam     *ghTeam `json:"requested_team"`
	CommitID          string  `json:"commit_id"`
	After             string  `json:"after"`
	Author            *ghUser `json:"author"`
	Committer         *ghUser `json:"committer"`
}

type review struct {
	ID          flexID  `json:"id"`
	User        *ghUser `json:"user"`
	State       string  `json:"state"`
	Body        string  `json:"body"`
	SubmittedAt string  `json:"submitted_at"`
	CommitID    string  `json:"commit_id"`
}

type reviewComment struct {
	ID        flexID  `json:"id"`
	User      *ghUser `json:"user"`
	Body      string  `json:"body"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type checkSuite struct {
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	UpdatedAt  string `json:"updated_at"`
	HeadSHA    string `json:"head_sha"`
	// Runs is latest_check_runs_count. Nil when GitHub did not say.
	Runs *int `json:"latest_check_runs_count"`
}

// idleSuiteAge is how long a suite may wait with no check runs before it is not counted. GitHub makes a suite for
// every installed app that listens to pushes, and an app that never runs leaves it queued for good: counted, the
// checks would read pending forever and never conclude.
const idleSuiteAge = 10 * time.Minute

// idle reports a suite that has waited idleSuiteAge with no check runs.
func (c checkSuite) idle(obs time.Time) bool {
	if strings.EqualFold(c.Status, "completed") || c.Runs == nil || *c.Runs != 0 || obs.IsZero() {
		return false
	}
	at, err := parseTime(c.UpdatedAt)
	return err == nil && obs.Sub(at) >= idleSuiteAge
}

type flexID string

func (f *flexID) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		return nil
	}
	if s[0] == '"' {
		s = strings.Trim(s, `"`)
	}
	*f = flexID(s)
	return nil
}

func (f flexID) String() string { return string(f) }

// buildInput is everything one pull request yielded. build turns it into items.
type buildInput struct {
	Name     string
	PR       pull
	Timeline []timelineEvent
	Reviews  []review
	Comments []reviewComment
	Checks   []checkSuite
	Fetched  bool // checks were requested
	Login    string
	Teams    map[string]bool
	Since    time.Time
	First    bool
	Observed time.Time
	Projects map[string]bool
	// SkipResolution when the API did not return the exact requested PR and base repository.
	SkipResolution bool
}

func build(in buildInput) ([]source.Item, error) {
	pr := in.PR
	if pr.author() == "" || pr.Number <= 0 || pr.owner == "" || pr.name == "" {
		return nil, fmt.Errorf("github: a pull request is missing its author or repository")
	}
	obs := in.Observed.UTC()
	snap := snapshot(pr, in.Reviews, in.Checks, in.Fetched, obs)
	var items []source.Item
	add := func(it source.Item, err error) error {
		if err != nil {
			return err
		}
		if !it.OccurredAt.IsZero() {
			items = append(items, it)
		}
		return nil
	}
	if in.First {
		if strings.EqualFold(pr.State, "open") && !pr.Merged {
			at, err := parseTime(pr.Created)
			if err != nil {
				return nil, err
			}
			if err := add(in.item(TypeOpened, "opened:"+strconv.FormatInt(pr.ID, 10), pr.author(), at, "", "", mentions(pr.Body, in.Login) || mentions(pr.Title, in.Login))); err != nil {
				return nil, err
			}
			reqs, err := currentRequests(in, obs)
			if err != nil {
				return nil, err
			}
			items = append(items, reqs...)
			if strings.EqualFold(pr.author(), in.Login) && in.Fetched {
				if it, ok := checksItem(in, obs); ok {
					items = append(items, it)
				}
			}
		}
		withSnaps, err := in.withSnapshots(items, snap)
		if err != nil {
			return nil, err
		}
		return stamp(withSnaps, snap, obs, in), nil
	}
	created, err := parseTime(pr.Created)
	if err == nil && !created.Before(in.Since) {
		if err := add(in.item(TypeOpened, "opened:"+strconv.FormatInt(pr.ID, 10), pr.author(), created, "", "", mentions(pr.Body, in.Login) || mentions(pr.Title, in.Login))); err != nil {
			return nil, err
		}
	}
	merged := pr.Merged
	for _, e := range in.Timeline {
		if e.Event == "merged" {
			merged = true
		}
	}
	for _, e := range in.Timeline {
		at := eventTime(e)
		if at.IsZero() || at.Before(in.Since) {
			continue
		}
		var err error
		switch e.Event {
		case "ready_for_review":
			err = add(in.item(TypeReady, "timeline:"+e.ID.String(), loginOf(e.Actor), at, "", "", false))
		case "review_requested":
			who := loginOf(e.RequestedReviewer)
			actor := loginOf(e.ReviewRequester)
			if actor == "" {
				actor = loginOf(e.Actor)
			}
			team := ""
			if e.RequestedTeam != nil {
				team = e.RequestedTeam.key()
			}
			err = add(in.itemRequested(TypeReviewRequested, "timeline:"+e.ID.String(), actor, at, "", "", in.addressedRequest(who, team), in.requestedName(who, team)))
		case "review_request_removed":
			actor := loginOf(e.Actor)
			if actor == "" {
				actor = loginOf(e.ReviewRequester)
			}
			who, team := reviewTarget(e)
			addressed := who != "" && strings.EqualFold(who, in.Login) || inTeam(e.RequestedTeam, in.Teams)
			it, buildErr := in.item(TypeReviewRequestRemoved, "timeline:"+e.ID.String(), actor, at, "", "", addressed)
			// Even an own removal must not close unrelated asks. A non-ask key
			// represents 'close none' when the matching request isn't in the timeline.
			it.CloseOnly = []string{it.Key}
			if addressed && buildErr == nil {
				it.CloseOnly = append(it.CloseOnly, in.withdrawnRequests(who, team, at)...)
			}
			err = add(it, buildErr)
		case "reviewed":
			actor := loginOf(e.User)
			it, eerr := in.item(TypeReviewed, "review:"+e.ID.String(), actor, at, strings.ToLower(e.State), e.Body, mentions(e.Body, in.Login))
			err = add(observed(it, eerr, "review", e.ID.String()))
		case "commented":
			actor := loginOf(e.User)
			it, eerr := in.item(TypeCommented, "comment:"+e.ID.String(), actor, at, "", e.Body, mentions(e.Body, in.Login))
			err = add(observed(it, eerr, "comment", e.ID.String()))
		case "committed", "head_ref_force_pushed":
			// Commit author time is often older than the push. Do not filter pushes by that time; emit below.
			continue
		case "merged":
			it, eerr := in.item(TypeMerged, "timeline:"+e.ID.String(), loginOf(e.Actor), at, "", "", false)
			err = add(observed(it, eerr, "merge", mergeCommitSHA(e, pr)))
		case "closed":
			if merged {
				continue
			}
			err = add(in.item(TypeClosed, "timeline:"+e.ID.String(), loginOf(e.Actor), at, "", "", false))
		}
		if err != nil {
			return nil, err
		}
	}
	if err := in.addPushes(add); err != nil {
		return nil, err
	}
	for _, c := range in.Comments {
		at, err := parseTime(c.CreatedAt)
		if err != nil || at.Before(in.Since) {
			continue
		}
		it, err := in.item(TypeCommented, "review-comment:"+c.ID.String(), loginOf(c.User), at, "", c.Body, mentions(c.Body, in.Login))
		if err := add(observed(it, err, "comment", c.ID.String())); err != nil {
			return nil, err
		}
	}
	if strings.EqualFold(pr.author(), in.Login) && strings.EqualFold(pr.State, "open") && !pr.Merged && in.Fetched {
		if it, ok := checksItem(in, obs); ok && !it.OccurredAt.Before(in.Since) {
			items = append(items, it)
		}
	}
	items, err = in.withSnapshots(items, snap)
	if err != nil {
		return nil, err
	}
	items = stamp(items, snap, obs, in)
	if !in.SkipResolution {
		items = append(items, in.resolutions(in.Since)...)
	}
	return items, nil
}

// A withdrawal can close only review asks for the same reviewer or team that preceded it.
// GitHub's timestamps have second precision; do not guess about events in the same second.
func (in buildInput) withdrawnRequests(who, team string, at time.Time) []string {
	var keys []string
	for _, e := range in.Timeline {
		if e.Event != "review_requested" || e.ID.String() == "" {
			continue
		}
		asked, askedTeam := reviewTarget(e)
		when := eventTime(e)
		if !strings.EqualFold(asked, who) || askedTeam != team || when.IsZero() || !when.Before(at) {
			continue
		}
		changeID := "timeline:" + e.ID.String()
		key, _ := source.FitKey(fmt.Sprintf("github:%s/%s#%d:%s", in.PR.owner, in.PR.name, in.PR.Number, changeID), changeID)
		keys = append(keys, key)
	}
	return keys
}

func reviewTarget(e timelineEvent) (who, team string) {
	return loginOf(e.RequestedReviewer), e.RequestedTeam.key()
}

func currentRequests(in buildInput, obs time.Time) ([]source.Item, error) {
	pending := map[string]bool{}
	for _, u := range in.PR.RequestedReviewers {
		pending[strings.ToLower(u.Login)] = true
	}
	pendingTeams := map[string]bool{}
	for i := range in.PR.RequestedTeams {
		if key := in.PR.RequestedTeams[i].key(); key != "" {
			pendingTeams[key] = true
		}
	}
	var items []source.Item
	seen := map[string]bool{}
	for _, e := range in.Timeline {
		if e.Event != "review_requested" {
			continue
		}
		who := loginOf(e.RequestedReviewer)
		team := ""
		if e.RequestedTeam != nil {
			team = e.RequestedTeam.key()
		}
		userPending := who != "" && pending[strings.ToLower(who)] && !seen[strings.ToLower(who)]
		teamPending := team != "" && pendingTeams[team] && in.Teams[team] && !seen["team:"+team]
		if !userPending && !teamPending {
			continue
		}
		if who != "" {
			seen[strings.ToLower(who)] = true
		}
		if team != "" {
			seen["team:"+team] = true
		}
		at := eventTime(e)
		if at.IsZero() {
			at = obs
		}
		actor := loginOf(e.ReviewRequester)
		it, err := in.itemRequested(TypeReviewRequested, "timeline:"+e.ID.String(), actor, at, "", "", in.addressedRequest(who, team), in.requestedName(who, team))
		if err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return items, nil
}

func checksItem(in buildInput, obs time.Time) (source.Item, bool) {
	// Only a conclusion is a change: checks starting or still running are not events. The snapshot still says
	// pending (state.checks), on every other item of the pull request.
	conclusion := aggregateChecks(in.Checks, obs)
	if conclusion != "pass" && conclusion != "fail" {
		return source.Item{}, false
	}
	sha := in.PR.headSHA()
	if sha == "" {
		return source.Item{}, false
	}
	at := time.Time{}
	for _, c := range in.Checks {
		if c.idle(obs) {
			continue
		}
		if t, err := parseTime(c.UpdatedAt); err == nil && (at.IsZero() || t.After(at)) {
			at = t
		}
	}
	if at.IsZero() {
		// No check time and no server Date: do not invent a local-clock stamp that could become the cursor.
		if obs.IsZero() {
			return source.Item{}, false
		}
		at = obs
	}
	id := "checks:" + sha + ":" + conclusion
	// No actor and not own: a check finishing is not the person's act, and must not close their asks.
	it, err := in.item(TypeChecksChanged, id, "", at, "", "", false)
	if err != nil {
		return source.Item{}, false
	}
	return it, true
}

// withSnapshots adds a snapshot item beside each merge, close and check conclusion, so a rule can record the pull
// request's state when the change's own rule sends nothing. Each covers its change: the runner does not send it when
// the change is sent. It has no actor and is not own or addressed, so it closes and asks nothing unless its rule says.
func (in buildInput) withSnapshots(items []source.Item, snap map[string]string) ([]source.Item, error) {
	out := items
	for _, ch := range items {
		var what string
		switch ch.Type {
		case TypeMerged:
			what = "merged"
		case TypeClosed:
			what = "closed"
		case TypeChecksChanged:
			what = "checks " + checksWords(snap["checks"])
		default:
			continue
		}
		it, err := in.item(TypeSnapshot, "snapshot:"+ch.Version, "", ch.OccurredAt, "", "", false)
		if err != nil {
			return nil, err
		}
		it.EventTitle = "State: " + what
		it.Covers = ch.Key
		out = append(out, it)
	}
	return out, nil
}

func stamp(items []source.Item, snap map[string]string, obs time.Time, in buildInput) []source.Item {
	refs := references(in.PR.Title, in.PR.headRef(), in.Projects)
	seen := map[string]bool{}
	var out []source.Item
	for _, it := range items {
		if it.Key == "" || seen[it.Key] {
			continue
		}
		seen[it.Key] = true
		it.State = snap
		it.ObservedAt = &obs
		it.References = refs
		out = append(out, it)
	}
	return out
}

func (in buildInput) item(typ, changeID, actorLogin string, at time.Time, reviewState, body string, addressed bool) (source.Item, error) {
	return in.itemRequested(typ, changeID, actorLogin, at, reviewState, body, addressed, "")
}

func (in buildInput) itemRequested(typ, changeID, actorLogin string, at time.Time, reviewState, body string, addressed bool, requested string) (source.Item, error) {
	if changeID == "" {
		return source.Item{}, fmt.Errorf("github: a %s has no id", typ)
	}
	pr := in.PR
	fields := map[string]string{
		"repo":   pr.owner + "/" + pr.name,
		"number": strconv.Itoa(pr.Number),
		"title":  pr.Title,
		"url":    pr.HTMLURL,
		"author": pr.author(),
	}
	if pr.baseRef() != "" {
		fields["base"] = pr.baseRef()
	}
	if pr.headRef() != "" {
		fields["head_ref"] = pr.headRef()
	}
	if reviewState != "" {
		fields["review_state"] = reviewState
	}
	if body != "" {
		fields["body"] = body
	}
	actor := ""
	if actorLogin != "" && !strings.Contains(actorLogin, "@") {
		actor = "github:user:" + actorLogin
	} else if strings.Contains(actorLogin, "@") {
		actor = "github:email:" + actorLogin
	}
	own := actorLogin != "" && strings.EqualFold(actorLogin, in.Login)
	key, version := source.FitKey(fmt.Sprintf("github:%s/%s#%d:%s", pr.owner, pr.name, pr.Number, changeID), changeID)
	// The subject is the pull request an agent's act names as its target. Signal compares github: subjects in
	// lowercase (Signal DEC-242), so the casing GitHub returned still matches.
	return source.Item{
		Source:     in.Name,
		Subject:    fmt.Sprintf("github:pr:%s/%s#%d", pr.owner, pr.name, pr.Number),
		Key:        key,
		Type:       typ,
		EventTitle: eventTitle(typ, reviewState, changeID, requested),
		OccurredAt: at.UTC(),
		Actor:      actor,
		Own:        own,
		Addressed:  addressed,
		Fields:     fields,
		Version:    version,
	}, nil
}

// shortSHALen is the length of a short commit sha in an event title. The key keeps the full sha.
const shortSHALen = 7

// eventTitle describes the change. It uses the type, who was requested, the review state, the commit sha, and
// the check conclusion. It does not use the pull request title or any comment or review text.
func eventTitle(typ, reviewState, changeID, requested string) string {
	switch typ {
	case TypeOpened:
		return "Opened"
	case TypeReady:
		return "Ready for review"
	case TypeReviewRequested:
		if name := oneLine(requested); name != "" {
			return "Review requested from " + name
		}
		return "Review requested"
	case TypeReviewRequestRemoved:
		return "Review request removed"
	case TypeReviewed:
		if state := reviewWords(reviewState); state != "" {
			return "Reviewed: " + state
		}
		return "Reviewed"
	case TypeCommented:
		return "Commented"
	case TypePushed:
		if sha := shortSHA(strings.TrimPrefix(changeID, "push:")); sha != "" {
			return "Pushed " + sha
		}
		return "Pushed"
	case TypeChecksChanged:
		if words := checksWords(checksConclusion(changeID)); words != "" {
			return "Checks: " + words
		}
		return "Checks"
	case TypeMerged:
		return "Merged"
	case TypeClosed:
		return "Closed"
	case TypeSnapshot:
		return "State"
	default:
		return ""
	}
}

// requestedName is the login, or the team as org/slug when the request names a team. A login wins when both are set.
// It is empty when the person was requested, so the title reads "Review requested" and not as if the person had
// asked someone. A team keeps its name: the team was requested, not the person.
func (in buildInput) requestedName(login, team string) string {
	if login != "" {
		if strings.EqualFold(login, in.Login) {
			return ""
		}
		return login
	}
	return team
}

func reviewWords(state string) string {
	state = strings.ToLower(strings.TrimSpace(state))
	switch state {
	case "":
		return ""
	case "changes_requested":
		return "changes requested"
	default:
		return strings.ReplaceAll(state, "_", " ")
	}
}

func checksConclusion(changeID string) string {
	rest := strings.TrimPrefix(changeID, "checks:")
	if i := strings.LastIndex(rest, ":"); i >= 0 {
		return rest[i+1:]
	}
	return ""
}

func checksWords(conclusion string) string {
	switch conclusion {
	case "pass":
		return "passing"
	case "fail":
		return "failing"
	case "pending":
		return "pending"
	case "none":
		return "none"
	default:
		return conclusion
	}
}

// observed sets the namespaced native on an item that observes an act (DEC-29). A missing or unsafe id leaves
// native empty: Beacon does not invent one, and does not drop the item.
func observed(it source.Item, err error, kind, id string) (source.Item, error) {
	if err != nil {
		return it, err
	}
	it.Native = source.ActNative("github", kind, id)
	return it, nil
}

// mergeCommitSHA is the merge commit, from the timeline event Beacon already read, else the pull request's
// merge_commit_sha from the same read. Empty when neither was returned. It is not looked up.
func mergeCommitSHA(e timelineEvent, pr pull) string {
	sha := strings.TrimSpace(e.CommitID)
	if sha == "" && e.Event == "merged" {
		sha = strings.TrimSpace(e.SHA)
	}
	if sha == "" {
		sha = strings.TrimSpace(pr.MergeCommitSHA)
	}
	return strings.ToLower(sha)
}

func shortSHA(sha string) string {
	sha = strings.TrimSpace(sha)
	r := []rune(sha)
	if len(r) <= shortSHALen {
		return sha
	}
	return string(r[:shortSHALen])
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func snapshot(pr pull, reviews []review, checks []checkSuite, fetched bool, obs time.Time) map[string]string {
	state := strings.ToLower(pr.State)
	if pr.Merged {
		state = "merged"
	}
	draft := "false"
	if pr.Draft {
		draft = "true"
	}
	mergeable := "unknown"
	if pr.Mergeable != nil {
		mergeable = strconv.FormatBool(*pr.Mergeable)
	}
	var reviewers []string
	for _, u := range pr.RequestedReviewers {
		if u.Login != "" {
			reviewers = append(reviewers, u.Login)
		}
	}
	sort.Strings(reviewers)
	st := map[string]string{
		"state":               state,
		"draft":               draft,
		"head_sha":            pr.headSHA(),
		"mergeable":           mergeable,
		"requested_reviewers": strings.Join(reviewers, ","),
	}
	// The author as an identity (github:user:<login>), so a reader can tell the person's own pull requests from the
	// snapshot alone.
	if login := pr.author(); login != "" && !strings.Contains(login, "@") {
		st["author"] = "github:user:" + login
	}
	if d := reviewDecision(reviews, len(reviewers)); d != "" {
		st["review_decision"] = d
	}
	if fetched {
		st["checks"] = aggregateChecks(checks, obs)
	}
	return st
}

func reviewDecision(reviews []review, requested int) string {
	latest := map[string]string{}
	for _, r := range reviews {
		login := loginOf(r.User)
		if login == "" || strings.EqualFold(r.State, "pending") {
			continue
		}
		latest[strings.ToLower(login)] = strings.ToLower(r.State)
	}
	changes, approved := false, false
	for _, st := range latest {
		switch st {
		case "changes_requested":
			changes = true
		case "approved":
			approved = true
		}
	}
	switch {
	case changes:
		return "changes_requested"
	case approved:
		return "approved"
	case requested > 0:
		return "review_required"
	default:
		return ""
	}
}

// aggregateChecks is the conclusion of the head's check suites. A suite idle with no check runs is not counted (idle).
func aggregateChecks(suites []checkSuite, obs time.Time) string {
	fail, pending, pass := false, false, false
	for _, s := range suites {
		if s.idle(obs) {
			continue
		}
		if !strings.EqualFold(s.Status, "completed") {
			pending = true
			continue
		}
		switch strings.ToLower(s.Conclusion) {
		case "failure", "timed_out", "cancelled", "action_required", "startup_failure", "stale":
			fail = true
		case "success", "neutral", "skipped":
			pass = true
		default:
			pending = true
		}
	}
	switch {
	case fail:
		return "fail"
	case pending:
		return "pending"
	case pass:
		return "pass"
	default:
		return "none"
	}
}

func (in buildInput) addressedRequest(login, team string) bool {
	if strings.EqualFold(login, in.Login) {
		return true
	}
	return team != "" && in.Teams[team]
}

func inTeam(t *ghTeam, teams map[string]bool) bool {
	if t == nil {
		return false
	}
	return teams[t.key()]
}

// addPushes emits a push when the head moved after the person's last review. Git author and committer dates are
// not the push time. The key is the sha, so a later pass that sees the same head does not send twice.
func (in buildInput) addPushes(add func(source.Item, error) error) error {
	if !personReviewed(in.Timeline, in.Reviews, in.Login) {
		return nil
	}
	last := -1
	lastSHA := ""
	for i, e := range in.Timeline {
		if e.Event == "reviewed" && strings.EqualFold(loginOf(e.User), in.Login) && !strings.EqualFold(e.State, "pending") {
			last = i
			if e.CommitID != "" {
				lastSHA = e.CommitID
			}
		}
	}
	for _, r := range in.Reviews {
		if strings.EqualFold(loginOf(r.User), in.Login) && r.CommitID != "" {
			lastSHA = r.CommitID
		}
	}
	seen := map[string]bool{}
	emit := func(sha, actor string, at time.Time) error {
		if sha == "" || seen[sha] || sha == lastSHA || at.IsZero() {
			return nil
		}
		seen[sha] = true
		return add(in.item(TypePushed, "push:"+sha, actor, at, "", "", false))
	}
	// The current head is the push, stamped with the pass Date. A committer date before the window must not drop
	// it. The only actor is a signed-in GitHub user on a force-push.
	head := in.PR.headSHA()
	headActor := ""
	for i, e := range in.Timeline {
		if last >= 0 && i <= last {
			continue
		}
		sha, actor := "", ""
		switch e.Event {
		case "committed":
			// A git author is not a signed-in actor. Suggestion commits and forged noreply addresses must not
			// become the person's own act (DEC-20).
			sha = e.SHA
		case "head_ref_force_pushed":
			sha, actor = e.After, loginOf(e.Actor)
		default:
			continue
		}
		if sha != "" && sha == head {
			if actor != "" {
				headActor = actor
			}
			continue
		}
		// Other commits stay inside the window. A missing time is not the pass Date: that would emit history.
		at, ok := pushTime(e)
		if !ok || (!in.Since.IsZero() && at.Before(in.Since)) {
			continue
		}
		if err := emit(sha, actor, at); err != nil {
			return err
		}
	}
	// A review with no commit_id still means the head may have moved. Empty lastSHA is not "same commit".
	if head != "" && head != lastSHA {
		if err := emit(head, headActor, in.Observed); err != nil {
			return err
		}
	}
	return nil
}

// pushTime orders a timeline commit. It is not a filter. A committer date is the rebase time. A force-push
// timeline event has created_at. Author date is not used.
func pushTime(e timelineEvent) (time.Time, bool) {
	if e.Event == "head_ref_force_pushed" {
		if t, err := parseTime(e.CreatedAt); err == nil {
			return t, true
		}
	}
	if t, err := parseTime(dateOf(e.Committer)); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func reviewRequested(pr pull, login string, teams map[string]bool) bool {
	for _, u := range pr.RequestedReviewers {
		if strings.EqualFold(u.Login, login) {
			return true
		}
	}
	for i := range pr.RequestedTeams {
		if teams[pr.RequestedTeams[i].key()] {
			return true
		}
	}
	return false
}

// involved reports whether the person is an author, assignee, reviewer, requested reviewer, mention, or commenter.
func involved(pr pull, events []timelineEvent, reviews []review, comments []reviewComment, login string, teams map[string]bool) bool {
	if strings.EqualFold(pr.author(), login) || reviewRequested(pr, login, teams) {
		return true
	}
	for _, u := range pr.Assignees {
		if strings.EqualFold(u.Login, login) {
			return true
		}
	}
	if mentions(pr.Title, login) || mentions(pr.Body, login) {
		return true
	}
	if personReviewed(events, reviews, login) {
		return true
	}
	for _, e := range events {
		if e.Event == "commented" && strings.EqualFold(loginOf(e.User), login) {
			return true
		}
		if (e.Event == "review_requested" || e.Event == "review_request_removed") && (strings.EqualFold(loginOf(e.RequestedReviewer), login) || inTeam(e.RequestedTeam, teams)) {
			return true
		}
		if e.Event == "commented" && mentions(e.Body, login) {
			return true
		}
		if e.Event == "reviewed" && mentions(e.Body, login) {
			return true
		}
	}
	for _, c := range comments {
		if strings.EqualFold(loginOf(c.User), login) || mentions(c.Body, login) {
			return true
		}
	}
	return false
}

func personReviewed(events []timelineEvent, reviews []review, login string) bool {
	for _, e := range events {
		if e.Event == "reviewed" && strings.EqualFold(loginOf(e.User), login) && !strings.EqualFold(e.State, "pending") {
			return true
		}
	}
	for _, r := range reviews {
		if strings.EqualFold(loginOf(r.User), login) && !strings.EqualFold(r.State, "pending") {
			return true
		}
	}
	return false
}

func loginOf(u *ghUser) string {
	if u == nil {
		return ""
	}
	if u.Login != "" {
		return u.Login
	}
	return u.Email
}

func eventTime(e timelineEvent) time.Time {
	for _, s := range []string{e.SubmittedAt, e.CreatedAt, dateOf(e.Author), dateOf(e.Committer)} {
		if t, err := parseTime(s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func dateOf(u *ghUser) string {
	if u == nil {
		return ""
	}
	return u.Date
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, fmt.Errorf("empty")
	}
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02T15:04:05.000-0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized time")
}

func mentions(text, login string) bool {
	if text == "" || login == "" {
		return false
	}
	re := regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9-])@` + regexp.QuoteMeta(login) + `(?:[^A-Za-z0-9-]|$)`)
	return re.MatchString(text)
}

func references(title, head string, projects map[string]bool) []string {
	if len(projects) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, text := range []string{title, head} {
		for _, m := range issueKeyPattern.FindAllString(text, -1) {
			proj := m[:strings.LastIndex(m, "-")]
			if !projects[proj] || seen[m] {
				continue
			}
			seen[m] = true
			out = append(out, "jira:"+m)
		}
	}
	sort.Strings(out)
	return out
}
