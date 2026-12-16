package review

import (
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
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
