package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

const (
	mcpStartSession     = "start_session"
	mcpGetRoutine       = "get_routine"
	mcpStartInstruction = "Begin by calling start_session; when the person says start, what needs me, or what should we work on, call it."
	sessionTimeout      = 4 * time.Second
	sessionLimit        = 12000
	// Leave room for the four top-level keys, braces, and section names.
	sessionPlaybookBudget = 5600
	sessionPersonBudget   = 2000
	sessionMachineBudget  = 1720
	sessionNowBudget      = 630 // per list, including its truncation marker
	sessionPage           = 10
)

var mcpSessionTools = func() []any {
	text := approval.Object{"type": "string", "maxLength": 120}
	start := rulesTool(mcpStartSession, "Call first in every session. Returns the playbook, your instructions and what's open now. Report shell and tool availability only if known.", approval.Object{
		"client": text, "shell": approval.Object{"type": "boolean"},
		"tools": approval.Object{"type": "array", "maxItems": 16, "items": text},
	})
	start["_meta"] = approval.Object{"anthropic/alwaysLoad": true}
	start["annotations"].(approval.Object)["openWorldHint"] = true
	return []any{start, rulesTool(mcpGetRoutine, "Read a named routine from the configured playbook. Use a name from start_session, not a path.", approval.Object{"name": text}, "name")}
}()

func mcpSessionName(message map[string]any) string {
	if message["method"] == "tools/call" {
		p, _ := message["params"].(map[string]any)
		name, _ := p["name"].(string)
		if name = normalizeRulesTool(name); name == mcpStartSession || name == mcpGetRoutine {
			return name
		}
	}
	return ""
}

type sessionSignal func(context.Context, string, map[string]any) map[string]any

type sessionRequest struct {
	client string
	signal sessionSignal // nil if normal assistant verification has not succeeded
}

func (f *mcpForwarder) sessionSignalRead(ctx context.Context, name string, args map[string]any) map[string]any {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(f.ctx, cancel)
	defer stop()
	id := "beacon-start-" + name
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args}})
	res, err := f.signalPost(ctx, body)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil
	}
	const limit = 512 << 10
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(raw) > limit || ctx.Err() != nil {
		return nil
	}
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	answers, ok := mcpAnswers(raw, kind == "text/event-stream")
	if !ok {
		return nil
	}
	for _, answer := range answers {
		m, _ := answer.(map[string]any)
		if m["id"] != id || m["method"] != nil || m["error"] != nil {
			continue
		}
		result, _ := m["result"].(map[string]any)
		if isError := result["isError"]; isError != nil && isError != false {
			return nil
		}
		content, _ := result["content"].([]any)
		if len(content) != 1 {
			return nil
		}
		block, _ := content[0].(map[string]any)
		text, _ := block["text"].(string)
		if block["type"] != "text" {
			return nil
		}
		v, _ := mcpDecode([]byte(text))
		obj, _ := v.(map[string]any)
		// Redact before projecting or excerpting, so a clip can't split the bearer
		// and leave a prefix. Re-encoding first exposes JSON-escaped ASCII echoes.
		canonical, _ := json.Marshal(obj)
		if redacted := f.key.Redact(canonical); !bytes.Equal(canonical, redacted) {
			v, _ = mcpDecode(redacted)
			obj, _ = v.(map[string]any)
		}
		return obj
	}
	return nil
}

// The client sees one text block containing JSON, not duplicated structured and
// text content. Budgets apply to that block's encoded bytes (at most as many characters).
func (f *mcpForwarder) sessionResult(id any, answer approval.Object) {
	b, err := json.Marshal(answer)
	if err != nil || len(b) > sessionLimit {
		answer = rulesToolError("unavailable", "Beacon could not assemble the session within its size limit.")
		b, _ = json.Marshal(answer)
	}
	f.emit(approval.Object{"jsonrpc": "2.0", "id": id, "result": approval.Object{
		"content": []approval.Object{{"type": "text", "text": string(b)}}, "isError": answer["error"] != nil,
	}})
}

func (f *mcpForwarder) handleSession(id any, name string, args approval.Object, request sessionRequest) {
	if name == mcpGetRoutine {
		routine, _ := args["name"].(string)
		routine = strings.TrimSuffix(routine, ".md")
		if len(args) != 1 || !routineName.MatchString(routine) {
			f.sessionResult(id, rulesToolError("invalid_routine_name", "Give one routine name, not a path."))
			return
		}
		_, settings := loadSessionSettings(f.state)
		ctx, cancel := context.WithTimeout(f.local, sessionTimeout)
		defer cancel()
		f.sessionResult(id, sessionRoutine(ctx, settings, routine))
		return
	}
	reported, ok := sessionReported(args, request.client)
	if !ok {
		f.sessionResult(id, rulesToolError("invalid", "Give only an optional client name, shell boolean, and up to 16 tool names."))
		return
	}
	dir, settings := loadSessionSettings(f.state)
	f.sessionResult(id, assembleSession(f.local, request, reported, settings, func(ctx context.Context) []string {
		return sessionActionTypes(ctx, dir)
	}, f.isRefused))
}

func loadSessionSettings(state string) (string, *actionexec.RunSettings) {
	dir, err := localstate.Dir(state, false)
	if err != nil {
		return "", nil
	}
	settings, _ := actionexec.LoadRunSettings(dir)
	return dir, settings
}

func sessionReported(args approval.Object, client string) (approval.Object, bool) {
	if approval.CheckKeys(args, "", "client", "shell", "tools") != nil {
		return nil, false
	}
	out := approval.Object{"client": sessionTextPrefix(client, 120)}
	if v, present := args["client"]; present {
		name, ok := v.(string)
		if !ok || len(name) > 120 {
			return nil, false
		}
		out["reported_client"] = name
	}
	if v, present := args["shell"]; present {
		if _, ok := v.(bool); !ok {
			return nil, false
		}
		out["shell"] = v
	}
	if v, present := args["tools"]; present {
		tools, ok := v.([]any)
		if !ok || len(tools) > 16 {
			return nil, false
		}
		for _, tool := range tools {
			name, ok := tool.(string)
			if !ok || name == "" || len(name) > 120 {
				return nil, false
			}
		}
		sessionPutList(out, "tools", tools, 650, false)
	}
	return out, true
}

func sessionActionTypes(ctx context.Context, dir string) []string {
	if dir == "" {
		return nil
	}
	type typesReply struct {
		Error, Field string
		Types        []struct{ Type string }
	}
	read := func(op string) typesReply {
		b, err := actsocket.Call(ctx, dir, approval.Object{"op": op}, 0)
		var reply typesReply
		if err != nil || json.Unmarshal(b, &reply) != nil {
			return typesReply{}
		}
		return reply
	}
	// Use the same inventory as beacon_act_types when supported. An older
	// service reports the unknown operation at /op; it has only CLI inventory.
	reply := read("action-types")
	if reply.Error == "invalid" && reply.Field == "/op" {
		reply = read("types")
	}
	if reply.Error != "" || reply.Types == nil {
		return nil
	}
	out := make([]string, 0, len(reply.Types))
	for _, entry := range reply.Types {
		if entry.Type == "" {
			return nil
		}
		out = append(out, entry.Type)
	}
	return out
}

func sessionUnavailable() approval.Object { return approval.Object{"status": "unavailable"} }

func assembleSession(ctx context.Context, req sessionRequest, machine approval.Object, settings *actionexec.RunSettings, handlers func(context.Context) []string, refused func() bool) approval.Object {
	ctx, cancel := context.WithTimeout(ctx, sessionTimeout)
	defer cancel()
	var wg sync.WaitGroup
	run := func(fn func()) {
		wg.Add(1)
		go func() { defer wg.Done(); fn() }()
	}
	var types []string
	var playbook approval.Object
	run(func() { types = handlers(ctx) })
	run(func() { playbook = sessionPlaybook(ctx, settings) })
	reads := []struct {
		section, tool, key string
		args               map[string]any
		project            func(map[string]any) approval.Object
	}{
		{"queue", "get_queue", "data", map[string]any{"status": "open", "limit": sessionPage, "text": false}, sessionQueue},
		{"projects", "get_project", "data", map[string]any{"status": "active", "limit": sessionPage, "text": false}, sessionProject},
		// This deployed Signal has a single-status filter, not an in-flight filter.
		// Take a bounded recent page and mark it partial when a cursor remains.
		{"runs", "get_runners", "runners", map[string]any{"limit": 50}, sessionRunner},
	}
	results := make([]approval.Object, len(reads))
	var person, asks approval.Object
	if req.signal != nil {
		run(func() {
			reply := req.signal(ctx, "get_instructions", map[string]any{})
			person = sessionPerson(reply)
			identity, _ := reply["person"].(map[string]any)
			handle, _ := identity["handle"].(string)
			viewer := "@" + strings.TrimPrefix(handle, "@")
			// Use the current handle confirmed by Signal, not an input argument,
			// an old configured handle, or the assistant's own identity.
			if sessionHandle.MatchString(viewer) {
				args := map[string]any{"q": "is:open to:" + viewer, "viewer": viewer, "group": "event", "limit": sessionPage, "text": false}
				asks = sessionList(req.signal(ctx, "search", args), "data", sessionAsk)
			}
		})
		for i, read := range reads {
			run(func() { results[i] = sessionList(req.signal(ctx, read.tool, read.args), read.key, read.project) })
		}
	}
	wg.Wait()
	now := approval.Object{}
	stopped := refused()
	if stopped || person == nil {
		person = sessionUnavailable()
	}
	if stopped || asks == nil {
		asks = sessionUnavailable()
	}
	now["open_asks"] = asks
	for i, read := range reads {
		result := results[i]
		if result == nil || stopped {
			result = sessionUnavailable()
		}
		now[read.section] = result
	}
	if types == nil {
		machine["handler_types"] = sessionUnavailable()
	} else {
		sessionPutList(machine, "handler_types", types, 900, false)
	}
	if settings == nil {
		machine["run_settings"] = sessionUnavailable()
	} else {
		sessionPutList(machine, "models", settings.Models, 1160, false)
		sessionPutList(machine, "checkouts", settings.Checkouts, sessionMachineBudget, false)
	}
	return approval.Object{"playbook": playbook, "person": person, "machine": machine, "now": now}
}

var sessionHandle = regexp.MustCompile(`^@[a-z0-9][a-z0-9_.-]{0,127}$`)

func sessionList(reply map[string]any, key string, project func(map[string]any) approval.Object) approval.Object {
	rows, ok := reply[key].([]any)
	if !ok {
		return nil
	}
	items := []approval.Object{}
	partial := reply["next_cursor"] != nil || reply["next"] != nil
	for _, row := range rows {
		value, ok := row.(map[string]any)
		if !ok {
			return nil
		}
		if item := project(value); len(item) != 0 {
			if len(items) == sessionPage {
				partial = true
				break
			}
			items = append(items, item)
		}
	}
	out := approval.Object{}
	sessionPutList(out, "items", items, sessionNowBudget, partial)
	return out
}

func sessionFields(row map[string]any, chars int, keys ...string) approval.Object {
	out := approval.Object{}
	for _, key := range keys {
		switch v := row[key].(type) {
		case string:
			out[key] = sessionTextPrefix(v, chars)
		case json.Number, bool:
			out[key] = v
		}
	}
	return out
}

func sessionChild(out approval.Object, row map[string]any, key string, keys ...string) {
	child, _ := row[key].(map[string]any)
	if value := sessionFields(child, 96, keys...); len(value) != 0 {
		out[key] = value
	}
}

func sessionPerson(reply map[string]any) approval.Object {
	rows, ok := reply["instructions"].([]any)
	person, personOK := reply["person"].(map[string]any)
	if !ok || !personOK {
		return nil
	}
	out := approval.Object{"person": sessionFields(person, 120, "id", "handle", "name")}
	instructions := []approval.Object{}
	partial := false
	for _, raw := range rows {
		row, ok := raw.(map[string]any)
		if !ok {
			return nil
		}
		item := sessionFields(row, 120, "id", "event_id", "category", "scope", "said_at", "set_at")
		if text, ok := row["text"].(string); ok {
			item["text"] = sessionTextPrefix(text, 900)
			partial = partial || item["text"] != text
		}
		instructions = append(instructions, item)
		if len(instructions) == 40 {
			partial = partial || len(rows) > 40
			break
		}
	}
	sessionPutList(out, "instructions", instructions, sessionPersonBudget, partial)
	return out
}

func sessionAsk(row map[string]any) approval.Object {
	out := approval.Object{}
	sessionChild(out, row, "event", "id", "type", "title", "occurred_at")
	sessionChild(out, row, "thread", "id", "number", "title", "subject")
	return out
}

func sessionQueue(row map[string]any) approval.Object {
	out := approval.Object{}
	sessionChild(out, row, "thread", "id", "number", "title", "subject", "last_activity_at")
	sessionChild(out, row, "triage", "event_id", "status", "priority", "ball", "due", "next_action")
	return out
}

func sessionProject(row map[string]any) approval.Object {
	if row["status"] != "active" {
		return nil
	}
	out := sessionFields(row, 90, "slug", "subject", "title", "status", "ball", "due", "next_action", "event_id")
	sessionChild(out, row, "thread", "id", "number")
	return out
}

func sessionRunner(row map[string]any) approval.Object {
	switch row["status"] {
	case "requested", "queued", "starting", "working", "running", "waiting", "stalled", "host_offline":
		out := sessionFields(row, 96, "subject", "checkout", "model", "status", "since", "request", "host_online")
		sessionChild(out, row, "thread", "id", "number")
		return out
	default:
		return nil
	}
}

func sessionTextPrefix(text string, limit int) string {
	text = strings.ToValidUTF8(text, "\uFFFD")
	if len(text) <= limit {
		return text
	}
	end := limit
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end]
}

func sessionSize(value any) int {
	b, _ := json.Marshal(value)
	return len(b)
}

func sessionPutList[T any](out approval.Object, key string, list []T, budget int, partial bool) {
	// Reserve space for the marker before adding rows; never cut a JSON value.
	marker := key + "_truncated"
	out[marker] = true
	for n := 0; n <= len(list); n++ {
		out[key] = list[:n]
		if sessionSize(out) > budget && n > 0 {
			out[key] = list[:n-1]
			return
		}
	}
	if !partial {
		delete(out, marker)
	}
}

func sessionPutText(out approval.Object, key, text string, budget, rawLimit int) {
	marker := key + "_truncated"
	out[marker] = true
	lo, hi := 0, min(len(text), rawLimit)
	for lo < hi {
		mid := lo + (hi-lo+1)/2
		out[key] = sessionTextPrefix(text, mid)
		if sessionSize(out) > budget {
			hi = mid - 1
		} else {
			lo = mid
		}
	}
	out[key] = sessionTextPrefix(text, lo)
	if out[key] == text {
		delete(out, marker)
	}
}
