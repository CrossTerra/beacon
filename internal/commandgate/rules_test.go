package commandgate

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func parsed(t *testing.T, body string) Command {
	t.Helper()
	o, err := approval.ParseObject([]byte(`{"c":` + body + `}`))
	if err != nil {
		t.Fatal(err)
	}
	c, err := approval.ParseCommand(o["c"])
	if err != nil {
		t.Fatalf("ParseCommand(%s): %v", body, err)
	}
	return c
}

func TestParseCommandRefusesBadShapes(t *testing.T) {
	long := strings.Repeat("x", 4_001)
	for _, body := range []string{
		`[]`,
		`{"program":"gh","subcommand":[],"options":[],"arguments":[],"extra":1}`,
		`{"program":"/usr/bin/gh","subcommand":[],"options":[],"arguments":[]}`,
		`{"program":"gh","subcommand":["pr","view","x","y"],"options":[],"arguments":[]}`,
		`{"program":"gh","subcommand":["PR"],"options":[],"arguments":[]}`,
		`{"program":"gh","subcommand":[],"options":[{"name":"repo","value":null}],"arguments":[]}`,
		`{"program":"gh","subcommand":[],"options":[{"name":"--repo"}],"arguments":[]}`,
		`{"program":"gh","subcommand":[],"options":[{"name":"--repo","value":1}],"arguments":[]}`,
		`{"program":"gh","subcommand":[],"options":[],"arguments":["` + long + `"]}`,
		`{"program":"gh","subcommand":[],"options":[],"arguments":[],"embedded":"yes"}`,
		`{"program":"gh","options":[],"arguments":[]}`,
	} {
		o, err := approval.ParseObject([]byte(`{"c":` + body + `}`))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := approval.ParseCommand(o["c"]); err == nil {
			t.Errorf("ParseCommand(%s) accepted", body)
		}
	}
}

func TestRuleMatches(t *testing.T) {
	repo := "CrossTerra/signal"
	like := Rule{ID: "r1", Program: "gh", Subcommand: []string{"pr", "view"},
		Options: map[string]*string{"--repo": &repo, "--json": nil, "--web": nil}, From: "p1", AddedAt: time.Now()}
	seeds := Seeds()
	awsDescribe := seeds[10]
	for _, tc := range []struct {
		name string
		rule Rule
		cmd  string
		want bool
	}{
		{"same shape", like, `{"program":"gh","subcommand":["pr","view"],"options":[{"name":"--repo","value":"CrossTerra/signal"},{"name":"--json","value":"title"}],"arguments":["7"]}`, true},
		{"reordered, other values", like, `{"program":"gh","subcommand":["pr","view"],"options":[{"name":"--json","value":"state"},{"name":"--repo","value":"CrossTerra/signal"}],"arguments":["99"]}`, true},
		{"subset of options", like, `{"program":"gh","subcommand":["pr","view"],"options":[],"arguments":["1"]}`, true},
		{"flag listed", like, `{"program":"gh","subcommand":["pr","view"],"options":[{"name":"--web","value":null}],"arguments":[]}`, true},
		{"pinned value differs", like, `{"program":"gh","subcommand":["pr","view"],"options":[{"name":"--repo","value":"CrossTerra/monorepo"}],"arguments":[]}`, false},
		{"pinned option as a flag", like, `{"program":"gh","subcommand":["pr","view"],"options":[{"name":"--repo","value":null}],"arguments":[]}`, false},
		{"extra option", like, `{"program":"gh","subcommand":["pr","view"],"options":[{"name":"--comments","value":null}],"arguments":[]}`, false},
		{"other subcommand", like, `{"program":"gh","subcommand":["pr","merge"],"options":[],"arguments":[]}`, false},
		{"shorter subcommand", like, `{"program":"gh","subcommand":["pr"],"options":[],"arguments":[]}`, false},
		{"other program", like, `{"program":"hub","subcommand":["pr","view"],"options":[],"arguments":[]}`, false},
		{"embedded", like, `{"program":"gh","subcommand":["pr","view"],"options":[],"arguments":[],"embedded":true}`, false},
		{"seed glob", awsDescribe, `{"program":"aws","subcommand":["ec2","describe-instances"],"options":[{"name":"--region","value":"us-east-1"}],"arguments":[]}`, true},
		{"seed glob miss", awsDescribe, `{"program":"aws","subcommand":["ssm","get-parameter"],"options":[],"arguments":[]}`, false},
		{"version", versionRule("gh"), `{"program":"gh","subcommand":[],"options":[{"name":"--version","value":null}],"arguments":[]}`, true},
		{"version only", versionRule("gh"), `{"program":"gh","subcommand":[],"options":[{"name":"--version","value":null},{"name":"--repo","value":"x"}],"arguments":[]}`, false},
		{"seed glob needs the prefix", awsDescribe, `{"program":"aws","subcommand":["ec2","describe"],"options":[],"arguments":[]}`, false},
	} {
		if got := tc.rule.Matches(parsed(t, tc.cmd)); got != tc.want {
			t.Errorf("%s: Matches = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSeedsAreValidAndReadOnly(t *testing.T) {
	ids := map[string]bool{}
	for _, r := range Seeds() {
		r.AddedAt = time.Now()
		if err := r.check(); err != nil {
			t.Errorf("seed %s: %v", r.ID, err)
		}
		if ids[r.ID] {
			t.Errorf("duplicate seed %s", r.ID)
		}
		ids[r.ID] = true
		if r.Program == "aws" && r.AnyOptions && r.Subcommand[1] != "describe-*" && r.Subcommand[1] != "list-*" {
			t.Errorf("seed %s is not a describe or list", r.ID)
		}
		if !r.AnyOptions && (len(r.Subcommand) != 0 || len(r.Options) != 1 || r.Options["--version"] != nil) {
			t.Errorf("seed %s is neither a read nor --version", r.ID)
		}
		for _, w := range r.Subcommand {
			for _, write := range []string{"merge", "create", "close", "comment", "edit", "delete", "invoke", "put", "send", "api", "propose", "withdraw", "secret", "parameter"} {
				if strings.Contains(w, write) {
					t.Errorf("seed %s names %q", r.ID, write)
				}
			}
		}
	}
}

func TestStoreSeedsOnceAndRecordsMatches(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	s := NewStore(dir, func() time.Time { return at })
	view := parsed(t, `{"program":"gh","subcommand":["pr","view"],"options":[{"name":"--json","value":"title"}],"arguments":["7"]}`)
	merge := parsed(t, `{"program":"gh","subcommand":["pr","merge"],"options":[],"arguments":["7"]}`)
	if id, err := s.Check(view); err != nil || id != "seed-gh-pr-view" {
		t.Fatalf("Check(view) = %q, %v", id, err)
	}
	if id, err := s.Check(merge); err != nil || id != "" {
		t.Fatalf("Check(merge) = %q, %v", id, err)
	}
	info, err := os.Lstat(filepath.Join(dir, RulesFile))
	if err != nil || info.Mode() != 0o600 {
		t.Fatalf("rules file: %v %v", info, err)
	}
	// The owner removes a seed rule; Beacon never adds it back.
	var file rulesFile
	body, _ := os.ReadFile(filepath.Join(dir, RulesFile))
	if err := json.Unmarshal(body, &file); err != nil || !file.SeededAt.Equal(at) {
		t.Fatalf("rules file: %v %v", file.SeededAt, err)
	}
	file.Rules = file.Rules[1:]
	if err := s.save(file); err != nil {
		t.Fatal(err)
	}
	if id, err := s.Check(view); err != nil || id != "" {
		t.Fatalf("Check(view) after removal = %q, %v", id, err)
	}
	logged, err := os.Open(filepath.Join(dir, MatchesFile))
	if err != nil {
		t.Fatal(err)
	}
	defer logged.Close()
	var lines []matchEntry
	for sc := bufio.NewScanner(logged); sc.Scan(); {
		var e matchEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, e)
	}
	if len(lines) != 1 || lines[0].Rule != "seed-gh-pr-view" || lines[0].Command.Program != "gh" || !lines[0].At.Equal(at) {
		t.Fatalf("matches = %+v", lines)
	}
}

func TestStoreRefusesUnusableFiles(t *testing.T) {
	view := Command{Program: "gh", Subcommand: []string{"pr", "view"}}
	for name, body := range map[string]string{
		"not json":       "{",
		"version":        `{"version":2,"rules":[]}`,
		"unknown field":  `{"version":1,"rules":[],"extra":true}`,
		"any options":    `{"version":1,"rules":[{"id":"r1","program":"gh","subcommand":["pr","view"],"options":{},"any_options":true,"from":"p1","added_at":"2026-12-15T00:00:00Z"}]}`,
		"glob from user": `{"version":1,"rules":[{"id":"r1","program":"gh","subcommand":["pr","*"],"options":{},"from":"p1","added_at":"2026-12-15T00:00:00Z"}]}`,
		"duplicate id":   `{"version":1,"rules":[{"id":"r1","program":"gh","subcommand":[],"options":{},"from":"p1","added_at":"2026-12-15T00:00:00Z"},{"id":"r1","program":"gh","subcommand":[],"options":{},"from":"p1","added_at":"2026-12-15T00:00:00Z"}]}`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, RulesFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if id, err := NewStore(dir, nil).Check(view); err == nil || id != "" {
			t.Errorf("%s: Check = %q, %v", name, id, err)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, RulesFile), []byte(`{"version":1,"rules":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(dir, nil).Check(view); err == nil {
		t.Error("a group-readable rules file was used")
	}
}

func TestStoreRotatesTheMatchRecord(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, MatchesFile)
	if err := os.WriteFile(path, make([]byte, matchesLimit), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewStore(dir, nil)
	if id, err := s.Check(Command{Program: "gh", Subcommand: []string{"pr", "view"}}); err != nil || id == "" {
		t.Fatalf("Check = %q, %v", id, err)
	}
	if info, err := os.Stat(path + ".1"); err != nil || info.Size() != matchesLimit {
		t.Fatalf("rotated record: %v", err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() == 0 || info.Size() > 1024 {
		t.Fatalf("new record: %v", err)
	}
}

func TestRuleForPinsScopeOptionsAndSavesOnlyReviewedRules(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	c := parsed(t, `{"program":"gh","subcommand":["pr","merge"],"options":[{"name":"--repo","value":"CrossTerra/signal"},{"name":"--json","value":"title"},{"name":"--web","value":null}],"arguments":["7"]}`)
	pinned := map[string]bool{}
	for _, name := range ScopeOptions {
		pinned[name] = true
	}
	r, err := RuleFor(c, pinned, "apr_01M9YH2QXQE5PB9EPVXD6JQERV", at)
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "permit-01m9yh2qxqe5pb9epvxd6jqerv" || r.From != "apr_01M9YH2QXQE5PB9EPVXD6JQERV" || *r.Options["--repo"] != "CrossTerra/signal" ||
		r.Options["--json"] != nil || r.Options["--web"] != nil || len(r.Options) != 3 {
		t.Fatalf("rule %+v", r)
	}
	other := parsed(t, `{"program":"gh","subcommand":["pr","merge"],"options":[{"name":"--json","value":"state"},{"name":"--repo","value":"CrossTerra/signal"}],"arguments":["99"]}`)
	elsewhere := parsed(t, `{"program":"gh","subcommand":["pr","merge"],"options":[{"name":"--repo","value":"CrossTerra/monorepo"}],"arguments":["1"]}`)
	if !r.Matches(other) || r.Matches(elsewhere) {
		t.Fatal("rule from a request matches the wrong commands")
	}
	st := r.Statement()
	if st["program"] != "gh" || st["options"].(approval.Object)["--repo"] != "CrossTerra/signal" || st["options"].(approval.Object)["--json"] != nil {
		t.Fatalf("statement %v", st)
	}
	twice := parsed(t, `{"program":"gh","subcommand":["pr","merge"],"options":[{"name":"--repo","value":"a/b"},{"name":"--repo","value":"c/d"}],"arguments":[]}`)
	if r2, err := RuleFor(twice, pinned, "apr_x", at); err != nil || r2.Options["--repo"] != nil {
		t.Fatalf("an option given twice with different values was pinned: %+v %v", r2, err)
	}
	if _, err := RuleFor(approval.Command{Program: "python3", Embedded: true}, nil, "apr_x", at); err == nil {
		t.Fatal("made a rule for embedded code")
	}

	dir := t.TempDir()
	s := NewStore(dir, func() time.Time { return at })
	if err := s.Add(r); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(r); err == nil {
		t.Fatal("added the same rule twice")
	}
	seed := Seeds()[0]
	seed.AddedAt = at
	if err := s.Add(seed); err == nil {
		t.Fatal("a review saved a seed rule")
	}
	broad := r
	broad.ID, broad.AnyOptions = "permit-broad", true
	if err := s.Add(broad); err == nil {
		t.Fatal("a review saved an any-options rule")
	}
	if id, err := s.Check(other); err != nil || id != r.ID {
		t.Fatalf("Check = %q, %v", id, err)
	}
	if id, _ := s.Check(other); id != r.ID {
		t.Fatal("second match")
	}
	if uses := s.Uses(); uses[r.ID] != 2 {
		t.Fatalf("uses %v", uses)
	}
	if err := s.Remove(r.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(r.ID); err == nil {
		t.Fatal("removed a missing rule")
	}
	if id, err := s.Check(other); err != nil || id != "" {
		t.Fatalf("after removal Check = %q, %v", id, err)
	}
}
