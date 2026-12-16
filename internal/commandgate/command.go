// Package commandgate keeps the rules that let the OpenCode gate run a caught command without asking
// (DEC-111). The gate plugin parses each shell command; Beacon matches the parsed command against the
// person's rules. A rule only ever lets the plugin run a command in the person's own process: Beacon
// performs nothing and releases no credential.
package commandgate

import (
	"regexp"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
)

const (
	maxSubcommand = 3
	maxOptions    = 64
	maxArguments  = 64
	maxValue      = 4_000
)

var (
	programPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	wordPattern    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	optionPattern  = regexp.MustCompile(`^(?:-[A-Za-z0-9]|--[A-Za-z0-9][A-Za-z0-9._-]{0,63})$`)
)

// Option is one option as written. Value is nil for a flag.
type Option struct {
	Name  string  `json:"name"`
	Value *string `json:"value"`
}

// Command is a shell command the gate plugin parsed: the program's base name, up to three subcommand
// words, its options in order and its positional arguments. Embedded marks code an interpreter runs
// that names a caught program; no rule ever matches it.
type Command struct {
	Program    string   `json:"program"`
	Subcommand []string `json:"subcommand"`
	Options    []Option `json:"options"`
	Arguments  []string `json:"arguments"`
	Embedded   bool     `json:"embedded,omitempty"`
}

// Invalid names the first bad field of a command without its value.
type Invalid string

func (Invalid) Error() string { return "invalid command field" }

// ParseCommand validates a command object from the socket. Unknown keys and oversized values are refused.
func ParseCommand(v any) (Command, error) {
	o, ok := v.(approval.Object)
	if !ok {
		return Command{}, Invalid("")
	}
	if err := approval.CheckKeys(o, "", "program", "subcommand", "options", "arguments", "embedded"); err != nil {
		return Command{}, Invalid("")
	}
	var c Command
	if c.Program, ok = o["program"].(string); !ok || !programPattern.MatchString(c.Program) {
		return Command{}, Invalid("/program")
	}
	words, ok := stringList(o["subcommand"], maxSubcommand, func(s string) bool { return wordPattern.MatchString(s) })
	if !ok {
		return Command{}, Invalid("/subcommand")
	}
	c.Subcommand = words
	if c.Arguments, ok = stringList(o["arguments"], maxArguments, validValue); !ok {
		return Command{}, Invalid("/arguments")
	}
	options, ok := o["options"].([]any)
	if !ok || len(options) > maxOptions {
		return Command{}, Invalid("/options")
	}
	c.Options = make([]Option, 0, len(options))
	for _, entry := range options {
		opt, ok := entry.(approval.Object)
		if !ok || approval.CheckKeys(opt, "", "name", "value") != nil || len(opt) != 2 {
			return Command{}, Invalid("/options")
		}
		name, ok := opt["name"].(string)
		if !ok || !optionPattern.MatchString(name) {
			return Command{}, Invalid("/options")
		}
		var value *string
		if opt["value"] != nil {
			s, ok := opt["value"].(string)
			if !ok || !validValue(s) {
				return Command{}, Invalid("/options")
			}
			value = &s
		}
		c.Options = append(c.Options, Option{Name: name, Value: value})
	}
	if v, present := o["embedded"]; present {
		if c.Embedded, ok = v.(bool); !ok {
			return Command{}, Invalid("/embedded")
		}
	}
	return c, nil
}

func validValue(s string) bool { return utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxValue }

func stringList(v any, max int, valid func(string) bool) ([]string, bool) {
	list, ok := v.([]any)
	if !ok || len(list) > max {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, entry := range list {
		s, ok := entry.(string)
		if !ok || !valid(s) {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}
