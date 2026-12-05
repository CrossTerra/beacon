package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
)

const (
	playbookCoreLimit = 4000
	routineLimit      = 8000
	playbookTreeLimit = 64 << 10
)

var (
	playbookOID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	routineName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`)
)

type playbookTree struct{ checkout, path, sha string }

// The binding shape is shared with the Signal-backed session reader.
type playbookBinding struct{ Origin, Person, Assistant string }

type playbookReader struct {
	binding playbookBinding
	dir     string
}

func openPlaybook(ctx context.Context, settings *actionexec.RunSettings) (playbookTree, bool) {
	checkout, ok := settings.PlaybookCheckout()
	if !ok {
		return playbookTree{}, false
	}
	// Don't let Git discover a parent repository if the registered checkout is gone.
	info, err := os.Lstat(filepath.Join(checkout.Path, ".git"))
	if err != nil || !(info.IsDir() || info.Mode().IsRegular()) {
		return playbookTree{}, false
	}
	p := playbookTree{checkout: checkout.Path, path: settings.Playbook.Path}
	b, ok := p.git(ctx, 65, false, "rev-parse", "--verify", "HEAD^{commit}")
	p.sha = strings.TrimSpace(string(b))
	return p, ok && playbookOID.MatchString(p.sha)
}

// Read only Git objects, not working files. Never run hooks, filters, or fetch
// missing objects (even in a partial clone); don't inherit Git overrides or secrets.
func (p playbookTree) git(ctx context.Context, limit int, prefixOK bool, args ...string) ([]byte, bool) {
	cmd := exec.CommandContext(ctx, "/usr/bin/git", append([]string{"--literal-pathspecs", "-c", "protocol.allow=never"}, args...)...)
	cmd.Dir = p.checkout
	cmd.Env = []string{"PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_OPTIONAL_LOCKS=0", "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1", "GIT_ALLOW_PROTOCOL="}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, false
	}
	if err = cmd.Start(); err != nil {
		stdout.Close()
		return nil, false
	}
	b, readErr := io.ReadAll(io.LimitReader(stdout, int64(limit+1)))
	stdout.Close()
	waitErr := cmd.Wait()
	if readErr != nil || ctx.Err() != nil || (len(b) > limit && !prefixOK) || (len(b) <= limit && waitErr != nil) {
		return nil, false
	}
	return b, true // one extra byte tells callers a Markdown prefix was cut
}

func (p playbookTree) blobs(ctx context.Context, paths ...string) (map[string]string, bool) {
	b, ok := p.git(ctx, playbookTreeLimit, false, append([]string{"ls-tree", "-rz", "--full-tree", p.sha, "--"}, paths...)...)
	if !ok {
		return nil, false
	}
	out := map[string]string{}
	for line := range bytes.SplitSeq(b, []byte{0}) {
		meta, path, _ := bytes.Cut(line, []byte{'\t'})
		fields := strings.Fields(string(meta))
		// In particular, a symlink blob is not a Markdown file.
		if len(fields) == 3 && (fields[0] == "100644" || fields[0] == "100755") && fields[1] == "blob" && playbookOID.MatchString(fields[2]) {
			out[string(path)] = fields[2]
		}
	}
	return out, true
}

func playbookUnavailable() approval.Object {
	return approval.Object{"status": "playbook_unavailable", "message": "No readable committed playbook was found in the configured checkout."}
}

func sessionPlaybook(ctx context.Context, settings *actionexec.RunSettings) approval.Object {
	p, ok := openPlaybook(ctx, settings)
	if !ok {
		return playbookUnavailable()
	}
	corePath, routinesPath := p.path+"/core.md", p.path+"/routines/"
	blobs, ok := p.blobs(ctx, corePath, routinesPath)
	if !ok || blobs[corePath] == "" {
		return playbookUnavailable()
	}
	core, ok := p.git(ctx, playbookCoreLimit, true, "cat-file", "blob", blobs[corePath])
	if !ok || len(bytes.TrimSpace(core)) == 0 {
		return playbookUnavailable()
	}
	out := approval.Object{"git_sha": p.sha}
	sessionPutText(out, "core", string(core), 4300, playbookCoreLimit)
	var names []string
	for path := range blobs {
		file, inRoutines := strings.CutPrefix(path, routinesPath)
		name, markdown := strings.CutSuffix(file, ".md")
		if inRoutines && markdown && routineName.MatchString(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	index := []approval.Object{}
	for _, name := range names[:min(len(names), 64)] {
		b, ok := p.git(ctx, 2048, true, "cat-file", "blob", blobs[routinesPath+name+".md"])
		if !ok {
			break
		}
		index = append(index, approval.Object{"name": name, "summary": routineSummary(string(b))})
	}
	sessionPutList(out, "routines", index, sessionPlaybookBudget, len(index) != len(names))
	return out
}

func routineSummary(markdown string) string {
	for line := range strings.SplitSeq(markdown, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] >= '0' && line[0] <= '9' || strings.HasPrefix(line, "- ") {
			_, line, _ = strings.Cut(line, " ")
		}
		return sessionTextPrefix(strings.Join(strings.Fields(line), " "), 64)
	}
	return "Open this routine for its instructions."
}

func sessionRoutine(ctx context.Context, settings *actionexec.RunSettings, name string) approval.Object {
	p, ok := openPlaybook(ctx, settings)
	if !ok {
		return rulesToolError("playbook_unavailable", "No readable committed playbook was found in the configured checkout.")
	}
	path := p.path + "/routines/" + name + ".md"
	blobs, ok := p.blobs(ctx, path)
	if !ok || blobs[path] == "" {
		return rulesToolError("routine_unavailable", "No readable committed routine has that name.")
	}
	b, ok := p.git(ctx, routineLimit, true, "cat-file", "blob", blobs[path])
	if !ok {
		return rulesToolError("routine_unavailable", "No readable committed routine has that name.")
	}
	out := approval.Object{"name": name, "git_sha": p.sha}
	sessionPutText(out, "text", string(b), routineLimit, routineLimit)
	return out
}
