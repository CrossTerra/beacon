package approval

import (
	"errors"
	"regexp"
	"slices"
	"unicode/utf8"
)

// CommandPermit lets the OpenCode gate run one held command (DEC-111). It performs nothing outside Beacon
// and releases no credential.
const CommandPermit Action = "command.permit"

const (
	maxWritten    = 32_000
	maxCwd        = 1_024
	maxSubcommand = 3
	maxOptions    = 64
	maxArguments  = 64
	maxValue      = 4_000
)

var (
	// CommandProgram, CommandWord and CommandOption are shared with the command rules.
	CommandProgram = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	CommandWord    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	CommandOption  = regexp.MustCompile(`^(?:-[A-Za-z0-9]|--[A-Za-z0-9][A-Za-z0-9._-]{0,63})$`)
)

// Option is one option as written. Value is nil for a flag.
type Option struct {
	Name  string  `json:"name"`
	Value *string `json:"value"`
}

// Command is a shell command the OpenCode gate parsed: the program's base name, up to three subcommand
// words, its options in order and its positional arguments. Embedded marks code an interpreter runs
// that names a caught program; no rule ever matches it.
type Command struct {
	Program    string   `json:"program"`
	Subcommand []string `json:"subcommand"`
	Options    []Option `json:"options"`
	Arguments  []string `json:"arguments"`
	Embedded   bool     `json:"embedded,omitempty"`
}

// ParseCommand validates a command object from the socket. Unknown keys and oversized values are refused,
// naming the field without its value.
func ParseCommand(v any) (Command, error) {
	o, ok := v.(Object)
	if !ok {
		return Command{}, Invalid("")
	}
	return parseCommand(o)
}

var commandKeys = []string{"program", "subcommand", "options", "arguments", "embedded"}

func parseCommand(o Object, extra ...string) (Command, error) {
	if err := CheckKeys(o, "", append(slices.Clone(commandKeys), extra...)...); err != nil {
		return Command{}, err
	}
	var c Command
	var ok bool
	if c.Program, ok = o["program"].(string); !ok || !CommandProgram.MatchString(c.Program) {
		return Command{}, Invalid("/program")
	}
	words, ok := stringList(o["subcommand"], maxSubcommand, func(s string) bool { return CommandWord.MatchString(s) })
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
		opt, ok := entry.(Object)
		if !ok || CheckKeys(opt, "", "name", "value") != nil || len(opt) != 2 {
			return Command{}, Invalid("/options")
		}
		name, ok := opt["name"].(string)
		if !ok || !CommandOption.MatchString(name) {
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

// ValidCommandValue reports whether an option value or argument fits a command.
func ValidCommandValue(s string) bool { return validValue(s) }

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

// checkPermitParams validates command.permit params: a parsed command, the tool input as written, and the
// folder it runs in.
func checkPermitParams(o Object) error {
	if _, err := parseCommand(o, "as_written", "cwd"); err != nil {
		var bad Invalid
		if errors.As(err, &bad) {
			return Invalid("/params" + string(bad))
		}
		return Invalid("/params")
	}
	for _, f := range []struct {
		key string
		max int
	}{{"as_written", maxWritten}, {"cwd", maxCwd}} {
		if !(field{max: f.max}).matches(o[f.key]) {
			return Invalid("/params/" + f.key)
		}
	}
	return nil
}

// Command decodes a validated permit's parsed command.
func PermitCommand(params Object) (Command, error) { return parseCommand(params, "as_written", "cwd") }

func commandParamsSchema() Object {
	str := func(max int) Object { return Object{"type": "string", "maxLength": int64(max)} }
	list := func(items Object, max int) Object {
		return Object{"type": "array", "maxItems": int64(max), "items": items}
	}
	return Object{"type": "object", "additionalProperties": false,
		"required": []any{"arguments", "as_written", "cwd", "options", "program", "subcommand"},
		"properties": Object{
			"program":    Object{"type": "string", "pattern": CommandProgram.String()},
			"subcommand": list(Object{"type": "string", "pattern": CommandWord.String()}, maxSubcommand),
			"options": list(Object{"type": "object", "additionalProperties": false, "required": []any{"name", "value"},
				"properties": Object{"name": Object{"type": "string", "pattern": CommandOption.String()},
					"value": Object{"type": []any{"string", "null"}, "maxLength": int64(maxValue)}}}, maxOptions),
			"arguments":  list(str(maxValue), maxArguments),
			"embedded":   Object{"type": "boolean"},
			"as_written": Object{"type": "string", "minLength": int64(1), "maxLength": int64(maxWritten)},
			"cwd":        Object{"type": "string", "minLength": int64(1), "maxLength": int64(maxCwd)},
		}}
}
