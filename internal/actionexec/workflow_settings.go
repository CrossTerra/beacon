package actionexec

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/vault"
)

const (
	workflowFile          = `^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\.ya?ml$`
	workflowInput         = `^[A-Za-z_][A-Za-z0-9_-]{0,99}$`
	workflowSlot          = `^[a-z][a-z0-9-]{0,47}$`
	workflowBranch        = `^[A-Za-z0-9_][A-Za-z0-9._/+\-]{0,254}$`
	workflowMaxInputs     = 24
	workflowMaxFollow     = 720
	workflowMinFollow     = 10
	workflowDefaultFollow = 60
	workflowPath          = "/github/workflow_dispatch"
	defaultWorkflowRead   = "github-read"
	defaultWorkflowWrite  = "github-actions"
)

// WorkflowSettings prepares the private allow-list. Merely writing an entry has
// no effect on handler discovery, dispatch, approval windows or the contract.
type WorkflowSettings struct {
	Repo               string                       `json:"repo"`
	Workflow           string                       `json:"workflow"`
	Branches           []string                     `json:"branches,omitempty"`
	Production         *bool                        `json:"production,omitempty"`
	Window             *bool                        `json:"window,omitempty"`
	Inputs             map[string]WorkflowInputRule `json:"inputs,omitempty"`
	Environment        string                       `json:"environment,omitempty"`
	Services           map[string][]string          `json:"services,omitempty"`
	RefuseWhileRunning *bool                        `json:"refuse_while_running,omitempty"`
	FollowMinutes      int                          `json:"follow_minutes,omitempty"`
	ReadSlot           string                       `json:"read_slot,omitempty"`
	WriteSlot          string                       `json:"write_slot,omitempty"`
}

type WorkflowInputRule struct {
	OneOf   []string `json:"one_of,omitempty"`
	List    []string `json:"list,omitempty"`
	Boolean bool     `json:"boolean,omitempty"`
	Pattern string   `json:"pattern,omitempty"`
	Warn    []string `json:"warn,omitempty"`
}

var (
	safeInputCharRule = configString(`^[A-Za-z0-9._:/+\-]{1,100}$`)
	safeInputWarnRule = configString(`^[A-Za-z0-9._:/+\-]{1,100}(,[A-Za-z0-9._:/+\-]{1,100})*$`)
	refLikeWord       = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(ref|branch|sha|tag|commit)(?:$|[^a-z0-9])`)
	refLikeCamel      = regexp.MustCompile(`([a-z0-9])([A-Z])`)
)

func configArray(items *configRule, min, max int, unique bool) *configRule {
	return &configRule{Type: "array", Items: items, MinItems: min, MaxItems: max, Unique: unique}
}

func workflowSettingsRule() *configRule {
	pattern := configString("")
	pattern.MaxLength = 200
	pattern.Description = "Use an anchored RE2 regular expression that matches the entire value. The safe value alphabet still applies."
	input := configObject(map[string]*configRule{
		"one_of":  configArray(safeInputCharRule, 1, 20, true),
		"list":    configArray(safeInputCharRule, 1, 30, true),
		"boolean": {Type: "boolean", Const: true},
		"pattern": pattern,
		"warn":    configArray(safeInputWarnRule, 0, 30, true),
	})
	for _, key := range []string{"one_of", "list", "boolean", "pattern"} {
		input.OneOf = append(input.OneOf, configRule{Type: "object", Required: []string{key}})
	}
	readSlot, writeSlot := configString(workflowSlot), configString(workflowSlot)
	readSlot.Default, writeSlot.Default = defaultWorkflowRead, defaultWorkflowWrite
	return configArray(configObject(map[string]*configRule{
		"repo":                 repoSettingsRule().Items,
		"workflow":             configString(workflowFile),
		"branches":             configArray(configString(workflowBranch), 0, 10, true),
		"production":           {Type: "boolean", Default: true},
		"window":               {Type: "boolean", Default: true, Description: "No eligibility until the flag is separately approved with a passkey."},
		"inputs":               {Type: "object", Additional: input, Names: configString(workflowInput), MaxProperties: workflowMaxInputs},
		"environment":          configString(`^[^\x00-\x1f\x7f]{1,255}$`),
		"services":             {Type: "object", Additional: configArray(configString(`^[A-Za-z0-9_.-][A-Za-z0-9_./-]{0,254}$`), 1, 20, true), Names: configString(workflowInput), MaxProperties: 20},
		"refuse_while_running": {Type: "boolean", Default: true},
		"follow_minutes":       {Type: "integer", Minimum: workflowMinFollow, Maximum: workflowMaxFollow, Default: workflowDefaultFollow},
		"read_slot":            readSlot,
		"write_slot":           writeSlot,
	}, "repo", "workflow"), 1, 100, false)
}

func workflowRefLike(name string) bool {
	return refLikeWord.MatchString(refLikeCamel.ReplaceAllString(name, `${1}_${2}`))
}

var branchSyntax = regexp.MustCompile(workflowBranch)
var objectIDRef = regexp.MustCompile(`(?i)^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

func validWorkflowBranch(s string) bool {
	if !branchSyntax.MatchString(s) || objectIDRef.MatchString(s) || strings.HasPrefix(s, "refs/") || s == "HEAD" || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for component := range strings.SplitSeq(s, "/") {
		if component == "" || strings.HasPrefix(component, ".") || strings.HasSuffix(component, ".lock") {
			return false
		}
	}
	return true
}

func compileWorkflowPattern(pattern string) (*regexp.Regexp, bool) {
	if len(pattern) < 3 || len(pattern) > 200 || !strings.HasPrefix(pattern, "^") || !strings.HasSuffix(pattern, "$") {
		return nil, false
	}
	// Compile the expression by itself: wrapping it in a group could make
	// unbalanced syntax legal. Prefer a full match over a shorter alternative.
	r, err := regexp.Compile(pattern)
	if err != nil {
		return nil, false
	}
	r.Longest()
	return r, true
}

func validateWorkflowSettings(v any, c *ProviderConfig, add func(string, string, string)) {
	o, _ := v.(map[string]any)
	gh, _ := o["github"].(map[string]any)
	entries, _ := gh["workflow_dispatch"].([]any)
	if len(entries) > 0 {
		c.Adapters["github.workflow_dispatch"] = "staged"
	}
	seen := map[string]bool{}
	slots := map[string]string{defaultWorkflowRead: "read", "github-write": "merge", defaultWorkflowWrite: "actions", hubReadSlot: "hubspot", hubWriteSlot: "hubspot"}
	for i, raw := range entries {
		path := workflowPath + "/" + strconv.Itoa(i)
		w, _ := raw.(map[string]any)
		repo, _ := w["repo"].(string)
		file, _ := w["workflow"].(string)
		key := strings.ToLower(repo) + "/" + file
		if repo != "" && !approval.MergeRepository(repo) {
			add(path+"/repo", "invalid_name", "Use an exact owner/repository name.")
		}
		if repo != "" && file != "" {
			if seen[key] {
				add(path, "duplicate", "List each repository and workflow pair once.")
			}
			seen[key] = true
		}
		branches, _ := w["branches"].([]any)
		for n, value := range branches {
			if branch, ok := value.(string); ok && !validWorkflowBranch(branch) {
				add(path+"/branches/"+strconv.Itoa(n), "invalid_name", "Use a branch name, not a tag, SHA or fully qualified ref.")
			}
		}
		read, _ := w["read_slot"].(string)
		write, _ := w["write_slot"].(string)
		if read != "" && read == write {
			add(path+"/write_slot", "slot_shared", "Use different slots for read and Actions write credentials.")
		}
		for _, role := range [][3]string{{"read_slot", read, "read"}, {"write_slot", write, "actions"}} {
			field, name, kind := role[0], role[1], role[2]
			if name == "" {
				continue
			}
			if !vault.ValidSlotName(name) {
				add(path+"/"+field, "invalid_name", "Use an unreserved credential slot name.")
			} else if other, ok := slots[name]; ok && other != kind {
				add(path+"/"+field, "slot_kind_conflict", "Use a slot reserved only for this credential kind.")
			} else {
				slots[name] = kind
			}
		}
		inputs, _ := w["inputs"].(map[string]any)
		for _, k := range slices.Sorted(maps.Keys(inputs)) {
			p := pointer(path+"/inputs", k)
			if workflowRefLike(k) {
				add(p, "invalid_name", "Do not list an input that selects a branch, tag or commit.")
			}
			rule, _ := inputs[k].(map[string]any)
			if pattern, ok := rule["pattern"].(string); ok {
				if _, ok := compileWorkflowPattern(pattern); !ok {
					add(p+"/pattern", "invalid_pattern", "Use a bounded RE2 expression anchored with ^ and $.")
				}
			}
			// Validate warning values only when the rule itself has a usable shape.
			// Structural diagnostics already identify a broken rule or warning array.
			if len(rule) != 0 && !slices.ContainsFunc(c.Problems, func(problem ConfigProblem) bool {
				return problem.Path == p || strings.HasPrefix(problem.Path, p+"/")
			}) {
				b, _ := json.Marshal(rule)
				var typed WorkflowInputRule
				if json.Unmarshal(b, &typed) == nil {
					for i, value := range typed.Warn {
						if !typed.Allows(value) {
							add(p+"/warn/"+strconv.Itoa(i), "invalid_value", "Use a warning value allowed by this input rule.")
						}
					}
				}
			}
		}
	}
}

// Allows tests a supplied value against the chosen rule and the invariant safe alphabet.
func (r WorkflowInputRule) Allows(value string) bool {
	switch {
	case r.List != nil:
		if strings.Count(value, ",") >= 30 || !safeInputWarnRule.match.MatchString(value) {
			return false
		}
		seen := map[string]bool{}
		for item := range strings.SplitSeq(value, ",") {
			if seen[item] || !slices.Contains(r.List, item) {
				return false
			}
			seen[item] = true
		}
		return true
	case !safeInputCharRule.match.MatchString(value):
		return false
	case r.OneOf != nil:
		return slices.Contains(r.OneOf, value)
	case r.Boolean:
		return value == "true" || value == "false"
	default:
		pattern, ok := compileWorkflowPattern(r.Pattern)
		if !ok {
			return false
		}
		match := pattern.FindStringIndex(value)
		return match != nil && match[0] == 0 && match[1] == len(value)
	}
}
