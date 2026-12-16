package review

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/commandgate"
)

// commandView shows a held command broken into its parts, so the person reads options rather than a
// shell string (DEC-111). Every value is proposer text: templates escape it and make invisible
// formatting visible.
type commandView struct {
	Heading   string // program and subcommand
	Lines     []field
	Embedded  bool
	Code      string // what an interpreter runs, for an embedded command
	AsWritten string
	Cwd       string
}

func commandDisplay(params approval.Object) *commandView {
	c, err := approval.PermitCommand(params)
	if err != nil {
		return nil
	}
	v := &commandView{Heading: strings.Join(append([]string{c.Program}, c.Subcommand...), " "), Embedded: c.Embedded}
	v.AsWritten, _ = params["as_written"].(string)
	v.Cwd, _ = params["cwd"].(string)
	if c.Embedded {
		v.Code = strings.Join(c.Arguments, " ")
		return v
	}
	for _, a := range c.Arguments {
		v.Lines = append(v.Lines, field{"argument", a})
	}
	for _, o := range c.Options {
		value := "(on)"
		if o.Value != nil {
			value = *o.Value
		}
		v.Lines = append(v.Lines, field{o.Name, value})
	}
	return v
}

// commandSummary is the Needs you row's one-line description.
func commandSummary(params approval.Object) (title, meta string) {
	v := commandDisplay(params)
	if v == nil {
		return actionName(approval.CommandPermit), ""
	}
	title = "Allow a command · " + v.Heading
	var parts []string
	if v.Embedded {
		parts = append(parts, "runs code that names a caught program")
	}
	for _, l := range v.Lines {
		if l.Key == "argument" {
			parts = append(parts, l.Value)
		} else if l.Value == "(on)" {
			parts = append(parts, l.Key)
		} else {
			parts = append(parts, l.Key+" "+l.Value)
		}
	}
	if v.Cwd != "" {
		parts = append(parts, "in "+v.Cwd)
	}
	return title, joinSummary(parts...)
}

// likeView offers, or shows, the rule "Allow commands like this" saves with one permit.
type likeView struct {
	ID, CSRF string
	Offer    bool // the plain review: offer to make a rule
	Active   bool // this review's assertion also binds Summary's rule
	Summary  string
	Options  []likeOption
}

type likeOption struct {
	Name, Value  string
	Pinned, Flag bool
}

type commandRuleRow struct {
	ID, Summary, From, Added string
	Seed                     bool
	Uses                     int
}

// likeRule builds the like-this offer or rule for a single permit. A refusal is a fixed message.
func (s *Site) likeRule(r *http.Request, sess session, p approval.Proposal, f approval.Frozen, like bool, item *held) (*likeView, string) {
	c, err := approval.PermitCommand(f.Params)
	if err != nil {
		return nil, ""
	}
	if c.Embedded {
		if like {
			return nil, "Code an interpreter runs can only be allowed once"
		}
		return nil, ""
	}
	view := &likeView{ID: p.ID, CSRF: sess.csrf}
	if !like {
		view.Offer = true
		return view, ""
	}
	pinned := map[string]bool{}
	if r.PostForm.Has("like_form") {
		for _, name := range r.PostForm["pin"] {
			pinned[name] = true
		}
	} else {
		for _, name := range commandgate.ScopeOptions {
			pinned[name] = true
		}
	}
	rule, err := commandgate.RuleFor(c, pinned, p.ID, s.now())
	if err != nil {
		return nil, "This command cannot be made into a rule"
	}
	item.rule = &rule
	view.Active, view.Summary = true, ruleSummary(rule)
	seen := map[string]bool{}
	for _, o := range c.Options {
		if seen[o.Name] {
			continue
		}
		seen[o.Name] = true
		opt := likeOption{Name: o.Name, Flag: o.Value == nil, Pinned: rule.Options[o.Name] != nil}
		if o.Value != nil {
			opt.Value = *o.Value
		}
		view.Options = append(view.Options, opt)
	}
	return view, ""
}

// ruleSummary describes what a rule lets run without asking.
func ruleSummary(r commandgate.Rule) string {
	parts := []string{strings.Join(append([]string{r.Program}, r.Subcommand...), " ")}
	if r.AnyOptions {
		return joinSummary(append(parts, "any options and arguments")...)
	}
	for _, name := range slices.Sorted(maps.Keys(r.Options)) {
		if v := r.Options[name]; v != nil {
			parts = append(parts, name+" = "+*v)
		} else {
			parts = append(parts, name+" any value")
		}
	}
	if len(r.Options) == 0 {
		parts = append(parts, "no options")
	}
	return joinSummary(append(parts, "options in any order, any arguments")...)
}

func (s *Site) removeCommandRule(w http.ResponseWriter, r *http.Request) {
	id := r.PostForm.Get("id")
	if s.actions.RemoveCommandRule == nil || len(r.PostForm["id"]) != 1 || id == "" || len(id) > 80 {
		http.NotFound(w, r)
		return
	}
	if err := s.actions.RemoveCommandRule(id); err != nil {
		renderRefusal(w, "Remove a command rule", approval.Refusal{Code: "not_removed", Detail: "The rule was not removed"})
		return
	}
	http.Redirect(w, r, "/settings#command-rules", http.StatusSeeOther)
}

// permitClickWindow returns the open window a click may allow a permit under, or 0. The session must be
// a passkey session whose latest assertion was made in this window, at or after it opened: the bar
// Try again uses. A beacon open session never qualifies (DEC-111).
func (s *Site) permitClickWindow(sess session, at time.Time) int64 {
	if s.actions.AllowPermit == nil || !s.canOpenWindow() || sess.Kind != viaPasskey || len(sess.Credential) == 0 {
		return 0
	}
	j, ok := s.journal.(interface {
		Window(time.Time) (*approval.OpenWindow, error)
	})
	if !ok {
		return 0
	}
	w, err := j.Window(at)
	a := sess.Assertion
	if err != nil || w == nil || a == nil || w.Sequence <= 0 || a.Window != w.Sequence || w.OpenedAt.IsZero() || a.At.Before(w.OpenedAt) {
		return 0
	}
	return w.Sequence
}

func (s *Site) allowPermitByClick(w http.ResponseWriter, r *http.Request, sess session) {
	id := r.PostForm.Get("id")
	if !approval.ValidID(id, "apr") || len(r.PostForm["id"]) != 1 {
		http.NotFound(w, r)
		return
	}
	at := s.now()
	window := s.permitClickWindow(sess, at)
	if window == 0 {
		renderRefusal(w, "Allow a command", approval.Refusal{Code: "passkey_needed",
			Detail: "A click allows a command only while approve-all is open, from a browser where you used your passkey after it opened. Review it with your passkey instead"})
		return
	}
	v, _, err := s.journal.Get(id, at)
	version, _ := strconv.ParseInt(r.PostForm.Get("version"), 10, 64)
	if err != nil || v.Type != approval.CommandPermit || v.Status != "pending" || version != 0 && version != v.Version {
		http.Error(w, "This request changed since you opened it.", http.StatusConflict)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), runResolveDeadline)
	defer cancel()
	resolved, err := s.resolveSelection(ctx, v.Proposal)
	if err != nil {
		refused(w, "Allow a command", err)
		return
	}
	f, err := resolved.Freeze(v.Proposal, "")
	if err == nil {
		err = s.actions.AllowPermit(f, sess.Credential, window)
	}
	if err != nil {
		refused(w, "Allow a command", err)
		return
	}
	if r.PostForm.Get("from") == "needs-you" {
		if rowResult(w, "Allowed once.") {
			return
		}
		http.Redirect(w, r, "/#row-"+id, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/p/"+id, http.StatusSeeOther)
}
