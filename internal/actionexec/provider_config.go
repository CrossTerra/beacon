package actionexec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/go-json-experiment/json/jsontext"
	"golang.org/x/sys/unix"
)

const MaxProviderConfig = 65536

type ConfigProblem struct {
	Path   string `json:"path"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type ProviderConfig struct {
	Status          string            `json:"config"`
	Adapters        map[string]string `json:"adapters"`
	Problems        []ConfigProblem   `json:"problems,omitempty"`
	settings        Settings
	body            []byte
	digest          [32]byte
	invalid         bool // file-level error; no settings from this file can be used
	workflowInvalid bool
}

// This small schema vocabulary is both the publisher and the structural validator.
// Cross-field and provider-specific constraints are checked separately.
type configRule struct {
	Type          any                    `json:"type"`
	Properties    map[string]*configRule `json:"properties,omitempty"`
	Additional    any                    `json:"additionalProperties,omitempty"`
	Names         *configRule            `json:"propertyNames,omitempty"`
	MaxProperties int                    `json:"maxProperties,omitempty"`
	Required      []string               `json:"required,omitempty"`
	Items         *configRule            `json:"items,omitempty"`
	MinItems      int                    `json:"minItems,omitempty"`
	MaxItems      int                    `json:"maxItems,omitempty"`
	Unique        bool                   `json:"uniqueItems,omitempty"`
	Pattern       string                 `json:"pattern,omitempty"`
	MaxLength     int                    `json:"maxLength,omitempty"`
	Minimum       int64                  `json:"minimum,omitempty"`
	Maximum       int64                  `json:"maximum,omitempty"`
	Enum          []string               `json:"enum,omitempty"`
	Default       any                    `json:"default,omitempty"`
	Description   string                 `json:"description,omitempty"`
	OneOf         []configRule           `json:"oneOf,omitempty"`
	Const         any                    `json:"const,omitempty"`
	match         *regexp.Regexp
}

func configObject(properties map[string]*configRule, required ...string) *configRule {
	return &configRule{Type: "object", Properties: properties, Additional: false, Required: required}
}

func configNullable(o *configRule) *configRule {
	o.Type = []string{"object", "null"}
	return o
}

func configString(pattern string) *configRule {
	r := &configRule{Type: "string", Pattern: pattern}
	if pattern != "" {
		r.match = regexp.MustCompile(pattern)
	}
	return r
}

func configLimit(max, def int) *configRule {
	return &configRule{Type: "integer", Minimum: 1, Maximum: int64(max), Default: def}
}

const githubOriginPattern = `^https://[a-z0-9.-]{1,253}(:[0-9]{1,5})?(/api/v3)?$`

var providerSchema = configObject(map[string]*configRule{
	"github": configNullable(configObject(map[string]*configRule{
		"origin":                 configString(githubOriginPattern),
		"web_origin":             configString(`^https://[a-z0-9.-]{1,253}(:[0-9]{1,5})?$`),
		"user_id":                {Type: "integer", Minimum: 1, Maximum: 1<<53 - 1},
		"require_fine_grained":   {Type: "boolean", Default: true, Description: "Require a fine-grained personal token when saving an Actions slot; does not change the merge credential."},
		"intake_repositories":    repoSettingsRule(),
		"pr_create_repositories": repoSettingsRule(),
		"workflow_dispatch":      workflowSettingsRule(),
	}, "origin", "user_id")),
	"slack": configNullable(configObject(map[string]*configRule{
		"workspace": configString(slackID.String()),
		"user_id":   configString(slackUserID.String()),
	}, "workspace", "user_id")),
	"google": configNullable(configObject(map[string]*configRule{
		"account":        configString(""),
		"calendar_scope": {Type: "string", Default: calendarOwned, Enum: []string{"", calendarOwned, calendarEvents}},
	}, "account")),
	"hubspot": configNullable(configObject(map[string]*configRule{
		"portal":  {Type: "integer", Minimum: 1, Maximum: 1<<53 - 1},
		"account": configString(""),
	}, "portal", "account")),
	"signal": configNullable(configObject(map[string]*configRule{
		"origin": configString(""), "actor_id": configString(""), "person_id": configString(""), "handle": configString(""),
	}, "origin", "actor_id", "person_id", "handle")),
	"window_starts_per_hour":   configLimit(approval.MaxWindowStartsPerHour, approval.DefaultWindowStartsPerHour),
	"window_starts_per_minute": configLimit(approval.MaxWindowStartsPerMinute, approval.DefaultWindowStartsPerMinute),
	"window_preflight_retry_seconds": {
		Type: "integer", Default: approval.DefaultWindowPreflightRetrySeconds,
		Description: "Total automatic standing preflight retry time in seconds; 0 disables retries.",
		OneOf: []configRule{
			{Type: "integer", Const: int64(0)},
			{Type: "integer", Minimum: approval.MinWindowPreflightRetrySeconds, Maximum: approval.MaxWindowPreflightRetrySeconds},
		},
	},
	"gmail_sends_per_hour":    configLimit(approval.MaxGmailSendsPerHour, approval.DefaultGmailSendsPerHour),
	"hubspot_drafts_per_hour": configLimit(approval.MaxHubSpotDraftsPerHour, approval.DefaultHubSpotDraftsPerHour),
	"signal_record_actions":   recordOptInRule(),
	"approval_notices":        {Type: "boolean", Default: true},
	"window_ending_notice":    {Type: "boolean", Default: false},
})

func repoSettingsRule() *configRule {
	return &configRule{Type: "array", MaxItems: 100, Items: configString(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)}
}

func recordOptInRule() *configRule {
	names := approval.SignalRecordOptIns()
	return configArray(&configRule{Type: "string", Enum: names}, 0, len(names), true)
}

func ProviderSchema() []byte {
	b, err := json.MarshalIndent(struct {
		Schema string `json:"$schema"`
		Title  string `json:"title"`
		*configRule
	}{"https://json-schema.org/draft/2020-12/schema", "Beacon action-providers.json", providerSchema}, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

func pointer(path, key string) string {
	return path + "/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(key)
}

func (r configRule) acceptsInteger(n int64) bool {
	if len(r.OneOf) != 0 {
		matches := 0
		for _, rule := range r.OneOf {
			if rule.acceptsInteger(n) {
				matches++
			}
		}
		return matches == 1
	}
	if r.Const != nil {
		return n == r.Const
	}
	return r.Minimum <= n && n <= r.Maximum
}

func (r *configRule) validate(value any, path string, add func(string, string, string)) {
	wrong := func() { add(path, "wrong_type", "Use the JSON type specified in the provider schema.") }
	switch r.Type.(type) {
	case []string: // nullable object, for compatibility with earlier settings writers
		if value == nil {
			return
		}
	}
	dynamic, _ := r.Additional.(*configRule)
	if r.Properties != nil || dynamic != nil {
		o, ok := value.(map[string]any)
		if !ok {
			wrong()
			return
		}
		for _, k := range r.Required {
			if _, ok := o[k]; !ok {
				add(pointer(path, k), "required", "Supply the required setting.")
			}
		}
		if len(r.OneOf) != 0 {
			count := 0
			for _, rule := range r.OneOf {
				if _, ok := o[rule.Required[0]]; ok {
					count++
				}
			}
			if count != 1 {
				add(path, "rule_count", "Give exactly one of one_of, list, boolean or pattern.")
			}
		}
		if r.MaxProperties != 0 && len(o) > r.MaxProperties {
			add(path, "too_many", "Reduce the number of properties to the maximum in the provider schema.")
		}
		for _, k := range slices.Sorted(maps.Keys(o)) {
			p := pointer(path, k)
			if child := r.Properties[k]; child != nil {
				child.validate(o[k], p, add)
			} else if dynamic != nil {
				r.Names.validate(k, p, add)
				dynamic.validate(o[k], p, add)
			} else {
				add(p, "unknown_key", "Remove this field; it is not in the provider schema.")
			}
		}
		return
	}
	switch r.Type {
	case "boolean":
		if b, ok := value.(bool); !ok {
			wrong()
		} else if r.Const != nil && b != r.Const {
			add(path, "invalid_value", "Set the flag to true to select this rule.")
		}
	case "integer":
		n, ok := value.(json.Number)
		if !ok || strings.ContainsAny(string(n), ".eE") {
			wrong()
			return
		}
		i, err := n.Int64()
		if err != nil || !r.acceptsInteger(i) {
			add(path, "out_of_range", "Use an integer within the bounds in the provider schema.")
		}
	case "string":
		s, ok := value.(string)
		if !ok {
			wrong()
		} else if strings.HasPrefix(path, "/signal_record_actions/") && s == string(approval.HubSpotDraft) {
			add(path, "local_only", "Remove hubspot.email.draft from signal_record_actions: HubSpot drafts are local only.")
		} else if r.MaxLength != 0 && utf8.RuneCountInString(s) > r.MaxLength {
			add(path, "out_of_range", "Shorten the value to the length in the provider schema.")
		} else if r.match != nil && !r.match.MatchString(s) || len(r.Enum) > 0 && !slices.Contains(r.Enum, s) {
			if strings.HasSuffix(path, "/origin") || strings.HasSuffix(path, "/web_origin") {
				add(path, "invalid_origin", "Use a supported HTTPS API or web address without credentials, query or fragment.")
			} else if r.match == safeInputCharRule.match || r.match == safeInputWarnRule.match {
				add(path, "unsafe_value", "Use only safe input characters as specified in the provider schema.")
			} else {
				add(path, "invalid_name", "Use a value in the form specified in the provider schema.")
			}
		}
	case "array":
		a, ok := value.([]any)
		if !ok {
			wrong()
			return
		}
		if len(a) > r.MaxItems {
			add(path, "too_many", "Reduce the number of entries to the maximum in the provider schema.")
		}
		if len(a) < r.MinItems {
			add(path, "out_of_range", "Supply at least the minimum number of entries in the provider schema.")
		}
		seen := map[string]bool{}
		for i, item := range a {
			p := pointer(path, strconv.Itoa(i))
			r.Items.validate(item, p, add)
			if s, ok := item.(string); r.Unique && ok {
				if seen[s] {
					add(p, "duplicate", "Remove the repeated entry.")
				}
				seen[s] = true
			}
		}
	}
}

func CheckProviderConfig(b []byte) ProviderConfig {
	c := emptyProviderConfig("ok")
	c.digest = sha256.Sum256(b)
	add := func(path, code, detail string) {
		c.Problems = append(c.Problems, ConfigProblem{path, code, detail})
		c.Status = "invalid"
	}
	if len(b) > MaxProviderConfig {
		add("", "file_too_large", "Keep the provider settings file at or below 65,536 bytes.")
		c.invalid = true
		return c
	}
	if !jsontext.Value(b).IsValid() {
		add("", "json_invalid", "Use one valid JSON object with no duplicate keys.")
		c.invalid = true
		return c
	}
	c.body = bytes.Clone(b)
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var value any
	if err := d.Decode(&value); err != nil {
		add("", "json_invalid", "Use one valid JSON object with no duplicate keys.")
		c.invalid = true
		return c
	}
	providerSchema.validate(value, "", add)
	validateProviderBindings(value, &c, add)
	validateWorkflowSettings(value, &c, add)
	for _, p := range c.Problems {
		if p.Path == workflowPath || strings.HasPrefix(p.Path, workflowPath+"/") {
			c.Adapters["github.workflow_dispatch"] = "disabled"
			c.workflowInvalid = true
		} else {
			c.invalid = true
		}
	}
	if !c.invalid {
		if c.workflowInvalid { // remove the entire broken workflow adapter before typed decoding
			delete(value.(map[string]any)["github"].(map[string]any), "workflow_dispatch")
			b, _ = json.Marshal(value)
		}
		if err := json.Unmarshal(b, &c.settings); err != nil || c.settings.check() != nil {
			add("", "invalid_binding", "Check the provider bindings against the setup guide.")
			c.invalid = true
		}
	}
	if c.invalid {
		c.settings = Settings{}
		for adapter := range c.Adapters {
			c.Adapters[adapter] = "disabled"
		}
	}
	return c
}

func validateProviderBindings(value any, c *ProviderConfig, add func(string, string, string)) {
	o, _ := value.(map[string]any)
	for _, kind := range []string{"github", "slack", "google", "hubspot", "signal"} {
		if o[kind] == nil {
			continue
		}
		c.Adapters[kind] = "configured"
		m, _ := o[kind].(map[string]any)
		bad := func(k, code, detail string) {
			path := pointer("/"+kind, k)
			if !slices.ContainsFunc(c.Problems, func(p ConfigProblem) bool { return p.Path == path }) {
				add(path, code, detail)
			}
		}
		str := func(k string) string { s, _ := m[k].(string); return s }
		switch kind {
		case "github":
			for _, k := range []string{"origin", "web_origin"} {
				if s, ok := m[k].(string); ok && !validGitHubOrigin(s, k == "origin") {
					bad(k, "invalid_origin", "Use a canonical HTTPS address; only an API address may end in /api/v3.")
				}
			}
			for _, k := range []string{"intake_repositories", "pr_create_repositories"} {
				entries, _ := m[k].([]any)
				for i, v := range entries {
					if s, ok := v.(string); ok && !approval.MergeRepository(s) {
						p := "/github/" + k + "/" + strconv.Itoa(i)
						if !slices.ContainsFunc(c.Problems, func(problem ConfigProblem) bool { return problem.Path == p }) {
							add(p, "invalid_name", "Use an exact owner/repository name.")
						}
					}
				}
			}
		case "google", "hubspot":
			if s := str("account"); s != strings.ToLower(s) || !approval.ValidGmailAddress(s) {
				bad("account", "invalid_name", "Use the account’s lowercase email address.")
			}
		case "signal":
			if _, err := approval.RecordEgress(str("origin")); err != nil {
				bad("origin", "invalid_origin", "Use the Signal service origin.")
			}
			if a := str("actor_id"); !approval.ValidID(a, "act") || a == str("person_id") {
				bad("actor_id", "invalid_name", "Use the app actor ID, not the person’s ID.")
			}
			if !approval.ValidID(str("person_id"), "act") {
				bad("person_id", "invalid_name", "Use the person’s actor ID.")
			}
			if !approval.ValidSignalHandle(str("handle")) {
				bad("handle", "invalid_name", "Use the person’s handle without an @ prefix.")
			}
		}
	}
}

func emptyProviderConfig(status string) ProviderConfig {
	return ProviderConfig{Status: status, Adapters: map[string]string{"github": "disabled", "slack": "disabled", "google": "disabled", "hubspot": "disabled", "signal": "disabled", "github.workflow_dispatch": "disabled"}}
}

func ReadProviderConfig(path string) ProviderConfig {
	f, err := approval.OpenPrivate(path, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return emptyProviderConfig("absent")
	}
	if err == nil {
		defer f.Close()
		if b, err := io.ReadAll(io.LimitReader(f, MaxProviderConfig+1)); err == nil {
			return CheckProviderConfig(b)
		}
	}
	c := emptyProviderConfig("invalid")
	c.invalid = true
	c.Problems = []ConfigProblem{{"", "file_unreadable", "Use a regular owner-only (0600) settings file, not a link."}}
	return c
}

func ProviderConfigPath(dir string) string { return filepath.Join(dir, settingsName) }

func (c ProviderConfig) Settings() Settings { return c.settings }

// LogProblems reports fixed sections and problem codes only. Unknown JSON keys
// and map keys are operator input, not safe diagnostic data.
func (c ProviderConfig) LogProblems(w io.Writer) {
	if w == nil {
		return
	}
	sections := map[string][]string{}
	for _, p := range c.Problems {
		section, _, _ := strings.Cut(strings.TrimPrefix(p.Path, "/"), "/")
		if p.Path == workflowPath || strings.HasPrefix(p.Path, workflowPath+"/") {
			section = "github/workflow_dispatch"
		} else if providerSchema.Properties[section] == nil {
			section = ""
		}
		sections[section] = append(sections[section], p.Code)
	}
	for _, section := range slices.Sorted(maps.Keys(sections)) {
		codes := sections[section]
		slices.Sort(codes)
		fmt.Fprintf(w, "provider_config_invalid path=%q codes=%s\n", "/"+section, strings.Join(slices.Compact(codes), ","))
	}
}

const providerLoadReceipt = "provider-config-loaded"

// The receipt is a diagnostic only. It is neither a settings source nor proof of authority.
func (c ProviderConfig) MarkLoaded(dir string) error {
	if !approval.HoldsInstance(dir) {
		return approval.ErrLocked
	}
	return approval.WritePrivate(filepath.Join(dir, providerLoadReceipt), []byte(strconv.Itoa(os.Getpid())+"\n"+hex.EncodeToString(c.digest[:])+"\n"+c.Status))
}

func ClearProviderLoadReceipt(dir string) { _ = os.Remove(filepath.Join(dir, providerLoadReceipt)) }

func (c ProviderConfig) ChangedFrom(loaded ProviderConfig) bool {
	return c.digest != loaded.digest || c.Status != loaded.Status
}

func (c ProviderConfig) LoadedStatus(dir string) string {
	f, err := approval.OpenPrivate(filepath.Join(dir, providerLoadReceipt), os.O_RDONLY)
	if err != nil {
		return "unknown"
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 128))
	lines := strings.Split(string(b), "\n")
	if err != nil || len(lines) != 3 {
		return "unknown"
	}
	pid, err := strconv.Atoi(lines[0])
	if err != nil || pid <= 1 || syscall.Kill(pid, 0) != nil {
		return "unknown"
	}
	if c.Status != lines[2] || hex.EncodeToString(c.digest[:]) != lines[1] {
		return "changed since the service started"
	}
	return "matches startup settings"
}

func ValidateProviderSettings(next Settings) ProviderConfig {
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return CheckProviderConfig(nil)
	}
	return CheckProviderConfig(append(b, '\n'))
}

// SaveProviderConfig publishes an already-validated edit, including repairs to an
// isolated workflow section. Changes take effect only at service restart.
func SaveProviderConfig(dir string, base, next ProviderConfig) error {
	if next.Status != "ok" || next.invalid || next.workflowInvalid || len(next.body) == 0 {
		return errSettings
	}
	return saveProviderDocument(dir, base, next)
}

func saveProviderDocument(dir string, base, next ProviderConfig) error {
	if base.invalid || next.invalid || len(next.body) == 0 {
		return errSettings
	}
	if err := approval.PrivateDir(dir); err != nil {
		return err
	}
	lock, err := approval.OpenPrivate(filepath.Join(dir, "provider-config.lock"), os.O_RDWR|os.O_CREATE)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("another provider settings edit is in progress")
	}
	path := ProviderConfigPath(dir)
	current := ReadProviderConfig(path)
	if current.invalid || current.digest != base.digest || current.Status != base.Status {
		return errors.New("provider settings changed; read the settings again before saving")
	}
	return approval.WritePrivate(path, next.body)
}
