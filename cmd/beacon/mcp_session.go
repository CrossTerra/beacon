package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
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
	mcpStartInstruction = `Call start_session when the person says "Start Signal", and at the start of every conversation.`
	sessionTimeout      = 4 * time.Second
	sessionScopeTimeout = 2 * time.Second // within sessionTimeout, alongside Signal connection setup
	sessionLimit        = 12000
	// Leave room for top-level and Now keys, braces, and separators.
	sessionPlaybookBudget = 5850
	sessionPersonBudget   = 1000
	// The person section may widen to this only when the assembled session still fits sessionLimit.
	sessionPersonWideBudget = 2000
	sessionInstructionRows  = 40
	sessionMachineBudget    = 1000
	sessionNowBudget        = 1008 // per list, including truncation markers
	sessionPage             = 10
)

var mcpSessionTools = func() []any {
	text := approval.Object{"type": "string", "maxLength": 120}
	start := mcpTool(mcpStartSession, `Call this when the person says "Start Signal", and at the start of every conversation. Returns the playbook, your instructions, what's open now and Beacon's recent runs. Report shell and tool availability only if known.`, approval.Object{
		"client": text, "shell": approval.Object{"type": "boolean"},
		"tools": approval.Object{"type": "array", "maxItems": 16, "items": text},
	}, true, true)
	start["_meta"] = approval.Object{"anthropic/alwaysLoad": true}
	return []any{start, mcpTool(mcpGetRoutine, "Read a named routine from the released Signal playbook. Use a name from start_session, not a path.", approval.Object{"name": text}, true, false, "name"),
		mcpTool(mcpGetSystemStatus, "Read the running Beacon build, local health and the separate Signal status view. Available only in a personal session.", approval.Object{}, true, true)}
}()

type sessionSignal func(context.Context, string, map[string]any) (map[string]any, mcpFailure)

type sessionSocket func(context.Context, string, approval.Object, time.Duration) ([]byte, error)

type sessionRequest struct {
	client        string
	call          bool
	start         bool // start_session, whose caller-scope probe overlaps Signal connection setup
	deadline      time.Time
	scope         *sessionScope // probe started at admission; nil probes in handleSession
	signal        sessionSignal // nil if normal assistant verification has not succeeded
	signalFailure mcpFailure    // why verification is unavailable
	playbook      playbookReader
	fyis          func(context.Context) approval.Object
	health        func(context.Context) approval.Object
	runs          func(context.Context) approval.Object
	loops         func(context.Context) approval.Object
	status        bool
	statusDir     string // set only after verifying local personal scope
}

func (f *mcpForwarder) sessionSignalReply(ctx context.Context, name string, args map[string]any) (map[string]any, mcpFailure) {
	feature := "session_personal_reads"
	switch name {
	case "get_playbook":
		feature = "session_playbook"
	case "get_routine":
		feature = "get_routine"
	case mcpGetSystemStatus:
		feature = "get_system_status"
	}
	if missing := f.binding.capabilities(f.state).MissingFor(feature); missing != "" {
		return nil, mcpCapabilityFailure(missing)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(f.ctx, cancel)
	defer stop()
	id := "beacon-start-" + name
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args}})
	res, err := f.signalPost(ctx, body)
	if err != nil {
		var missing approval.MissingCapability
		if errors.As(err, &missing) {
			return nil, mcpCapabilityFailure(string(missing))
		}
		return nil, mcpFailure{reason: mcpUnreachable}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, mcpHTTPFailure(res.StatusCode)
	}
	const limit = 512 << 10
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || ctx.Err() != nil {
		return nil, mcpFailure{reason: mcpUnreachable}
	}
	if len(raw) > limit {
		return nil, mcpFailure{reason: mcpResponseError}
	}
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	answers, ok := mcpAnswers(raw, kind == "text/event-stream")
	if !ok {
		return nil, mcpFailure{reason: mcpResponseError}
	}
	for _, answer := range answers {
		m, _ := answer.(map[string]any)
		if !mcpRPCObject(m) || m["id"] != id || m["method"] != nil || m["error"] != nil {
			continue
		}
		result, _ := m["result"].(map[string]any)
		content, _ := result["content"].([]any)
		if len(content) != 1 {
			break
		}
		block, _ := content[0].(map[string]any)
		text, _ := block["text"].(string)
		if block["type"] != "text" {
			break
		}
		v, _ := mcpDecode([]byte(text))
		obj, _ := v.(map[string]any)
		if isError := result["isError"]; isError != nil && isError != false {
			if isError == true {
				return nil, mcpToolFailure(obj)
			}
			break
		}
		if obj == nil {
			break
		}
		// Redact before projecting or excerpting, so a clip can't split the bearer
		// and leave a prefix. Re-encoding first exposes JSON-escaped ASCII echoes.
		canonical, _ := json.Marshal(obj)
		if redacted := f.key.Redact(canonical); !bytes.Equal(canonical, redacted) {
			v, _ = mcpDecode(redacted)
			obj, _ = v.(map[string]any)
		}
		return obj, mcpFailure{}
	}
	return nil, mcpFailure{reason: mcpResponseError}
}

func mcpToolFailure(obj map[string]any) mcpFailure {
	n, _ := obj["status"].(json.Number)
	status, _ := strconv.Atoi(string(n))
	switch {
	case status >= 500 && status < 600:
		return mcpFailure{reason: mcpUnreachable, status: status}
	case status >= 400 && status < 500:
		return mcpFailure{reason: mcpResponseError, status: status}
	default:
		return mcpFailure{reason: mcpResponseError}
	}
}

// The client sees one text block containing JSON, not duplicated structured and
// text content. Budgets apply to that block's encoded bytes (at most as many characters).
func (f *mcpForwarder) sessionResult(id any, answer approval.Object) {
	f.sessionResultWithin(id, answer, sessionLimit)
}

func (f *mcpForwarder) sessionResultWithin(id any, answer approval.Object, limit int) {
	b, err := json.Marshal(answer)
	if err != nil || len(b) > limit {
		answer = rulesToolError("unavailable", "Beacon could not assemble the session within its size limit.")
		b, _ = json.Marshal(answer)
	}
	f.emit(approval.Object{"jsonrpc": "2.0", "id": id, "result": approval.Object{
		"content": []approval.Object{{"type": "text", "text": string(b)}}, "isError": answer["error"] != nil,
	}})
}

func (f *mcpForwarder) handleSession(id any, name string, args approval.Object, request sessionRequest) {
	ctx, cancel := context.WithDeadline(f.local, request.deadline)
	defer cancel()
	if name == mcpGetSystemStatus {
		switch {
		case len(args) != 0:
			f.sessionResult(id, rulesToolError("invalid", "System status takes no arguments."))
		case request.statusDir == "":
			f.sessionResult(id, nowUnavailable("personal_scope_required"))
		default:
			f.sessionResultWithin(id, f.systemStatus(ctx, request), systemStatusLimit)
		}
		return
	}
	if name == mcpGetRoutine {
		routine, _ := args["name"].(string)
		if len(args) != 1 || !routineName.MatchString(routine) {
			f.sessionResult(id, rulesToolError("invalid_routine_name", "Give one routine name, not a path."))
			return
		}
		request.playbook.dir, _ = localstate.Dir(f.state, false)
		f.sessionResult(id, sessionRoutine(ctx, request.playbook, routine))
		return
	}
	reported, ok := sessionReported(args, request.client)
	if !ok {
		f.sessionResult(id, rulesToolError("invalid", "Give only an optional client name, shell boolean, and up to 16 tool names."))
		return
	}
	dir, settings := loadSessionSettings(f.state)
	request.playbook.dir = dir
	var types []string
	var supervised *bool
	if request.scope != nil {
		types, supervised = request.scope.wait()
	} else {
		types, supervised = f.actionTypes(ctx, dir)
	}
	if supervised == nil || *supervised {
		out := approval.Object{"playbook": sessionPlaybook(ctx, request.playbook)}
		sessionPutHandlerTypes(out, types, sessionLimit)
		if supervised == nil {
			// Withhold the personal digest, but say why it is missing.
			for _, key := range []string{"person", "machine", "now"} {
				out[key] = nowUnavailable("scope_unknown")
			}
		}
		f.sessionResult(id, out)
		return
	}
	if request.signal != nil {
		request.fyis = func(ctx context.Context) approval.Object { return sessionReleaseFYIs(ctx, request.playbook) }
	}
	request.health = func(ctx context.Context) approval.Object {
		health := sessionBeaconHealth(ctx, dir, request.playbook.binding, time.Now())
		health["system"] = compactSystemStatus(f.observedSignal())
		attention := readApprovalAttention(ctx, dir, false)
		if attention == nil {
			attention = sessionUnavailable()
		}
		health["record_delivery"] = takeRecordDelivery(attention)
		health["approvals"] = attention
		return health
	}
	request.runs = func(ctx context.Context) approval.Object { return sessionRuns(ctx, dir, f.socketCall()) }
	request.loops = func(ctx context.Context) approval.Object { return sessionLoops(ctx, dir, f.socketCall()) }
	f.sessionResult(id, assembleSession(ctx, request, reported, settings, types, f.isRefused))
}

func (f *mcpForwarder) personalSession() bool {
	return f.personalSessionDir(f.local) != ""
}

func (f *mcpForwarder) personalSessionDir(ctx context.Context) string {
	dir, err := localstate.Dir(f.state, false)
	if err != nil {
		return ""
	}
	_, supervised := f.actionTypes(ctx, dir)
	if supervised != nil && !*supervised {
		return dir
	}
	return ""
}

// sessionScope is a caller-scope probe started while the serial reader sets up
// the Signal connection, so neither step's allowance comes out of the session
// reads. Both end by the session deadline.
type sessionScope struct {
	cancel     context.CancelFunc
	done       chan struct{}
	types      []string
	supervised *bool
}

// startSessionScope starts the probe for a start_session call whose arguments
// are valid. Whoever holds the request must call wait or stop.
func (f *mcpForwarder) startSessionScope(deadline time.Time) *sessionScope {
	ctx, cancel := context.WithDeadline(f.local, deadline)
	s := &sessionScope{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(s.done)
		dir, _ := localstate.Dir(f.state, false)
		s.types, s.supervised = f.actionTypes(ctx, dir)
	}()
	return s
}

func (s *sessionScope) wait() ([]string, *bool) {
	<-s.done
	s.cancel()
	return s.types, s.supervised
}

// stop cancels and joins the probe. It is safe on nil and after wait.
func (s *sessionScope) stop() {
	if s != nil {
		s.cancel()
		<-s.done
	}
}

// sessionStartValid reports whether handleSession would accept these
// start_session arguments, so a rejected call starts no probe.
func sessionStartValid(request mcpRequest) bool {
	params, ok := request.local["params"].(map[string]any)
	if !ok {
		return false
	}
	args, err := mcpLocalArgs(request.body, params)
	if err != nil {
		return false
	}
	_, ok = sessionReported(args, request.session.client)
	return ok
}

func (f *mcpForwarder) socketCall() sessionSocket {
	if f.socket != nil {
		return f.socket
	}
	return actsocket.Call
}

func (f *mcpForwarder) actionTypes(ctx context.Context, dir string) ([]string, *bool) {
	return sessionActionTypes(ctx, dir, f.socketCall())
}

func loadSessionSettings(state string) (string, *actionexec.RunSettings) {
	dir, err := localstate.Dir(state, false)
	if err != nil {
		return "", nil
	}
	settings, _ := actionexec.ReadRunSettings(dir)
	return dir, settings
}

func sessionReported(args approval.Object, client string) (approval.Object, bool) {
	if approval.CheckKeys(args, "", "client", "shell", "tools") != nil {
		return nil, false
	}
	out := approval.Object{}
	sessionPutText(out, "client", client, 155, 120)
	if v, present := args["client"]; present {
		name, ok := v.(string)
		if !ok || len(name) > 120 {
			return nil, false
		}
		sessionPutText(out, "reported_client", name, 305, 120)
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
		sessionPutList(out, "tools", tools, 440, false)
	}
	return out, true
}

func sessionActionTypes(ctx context.Context, dir string, call sessionSocket) ([]string, *bool) {
	if dir == "" {
		return nil, nil
	}
	var reply struct {
		Error      string
		Types      []struct{ Type string }
		Supervised *bool
	}
	// Scope and the filtered inventory must describe the same socket peer. Do
	// not fall back to an older service's unscoped inventory.
	ctx, cancel := context.WithTimeout(ctx, sessionScopeTimeout)
	defer cancel()
	b, err := call(ctx, dir, approval.Object{"op": "action-types", "include_scope": true}, 0)
	if err != nil || json.Unmarshal(b, &reply) != nil || reply.Error != "" || reply.Supervised == nil || reply.Types == nil {
		return nil, nil
	}
	out := make([]string, 0, len(reply.Types))
	for _, entry := range reply.Types {
		if entry.Type == "" {
			return nil, nil
		}
		out = append(out, entry.Type)
	}
	return out, reply.Supervised
}

func sessionUnavailable() approval.Object { return approval.Object{"status": "unavailable"} }

func nowUnavailable(reason string) approval.Object {
	return approval.Object{"status": "unavailable", "reason": reason}
}

func nowSignalReason(failure mcpFailure) string {
	switch {
	case failure.reason == mcpNotPaired:
		return "not_paired"
	case failure.reason == mcpIdentityMismatch:
		return "binding_mismatch"
	case failure.reason == mcpConflict:
		return "state_error"
	case failure.status == http.StatusUnauthorized || failure.status == http.StatusForbidden:
		return "refused"
	case failure.reason == mcpUnreachable:
		return "signal_unreachable"
	default:
		return "invalid_reply"
	}
}

func sessionPutHandlerTypes(out approval.Object, types []string, budget int) {
	if types == nil {
		out["handler_types"] = sessionUnavailable()
	} else {
		sessionPutList(out, "handler_types", types, budget, false)
	}
}

func assembleSession(ctx context.Context, req sessionRequest, machine approval.Object, settings *actionexec.RunSettings, types []string, refused func() bool) approval.Object {
	var wg sync.WaitGroup
	run := func(fn func()) {
		wg.Add(1)
		go func() { defer wg.Done(); fn() }()
	}
	var playbook approval.Object
	run(func() { playbook = sessionPlaybook(ctx, req.playbook) })
	var fyis, health, runs, loops approval.Object
	if req.fyis != nil {
		run(func() { fyis = req.fyis(ctx) })
	}
	if req.health != nil {
		run(func() { health = req.health(ctx) })
	}
	if req.runs != nil {
		run(func() { runs = req.runs(ctx) })
	}
	if req.loops != nil {
		run(func() { loops = req.loops(ctx) })
	}
	reads := []struct {
		tool, key string
		args      map[string]any
		project   func(map[string]any) approval.Object
	}{
		{"get_queue", "data", map[string]any{"status": "open", "limit": sessionPage, "text": false}, sessionQueue},
		{"get_project", "data", map[string]any{"status": "active", "limit": sessionPage, "text": false}, sessionProject},
	}
	type readReply struct {
		data    map[string]any
		failure mcpFailure
	}
	replies := make([]readReply, len(reads))
	var person, asks approval.Object
	var instructions map[string]any
	var askFailure mcpFailure
	if req.signal != nil {
		run(func() {
			reply, failure := req.signal(ctx, "get_instructions", map[string]any{})
			askFailure = failure
			instructions = reply
			person = sessionPerson(reply, sessionPersonBudget)
			identity, _ := reply["person"].(map[string]any)
			handle, _ := identity["handle"].(string)
			viewer := "@" + strings.TrimPrefix(handle, "@")
			// Use the current handle confirmed by Signal, not an input argument,
			// an old configured handle, or the assistant's own identity.
			if sessionHandle.MatchString(viewer) {
				args := map[string]any{"q": "is:open to:" + viewer, "viewer": viewer, "group": "event", "limit": sessionPage, "text": false}
				found, failure := req.signal(ctx, "search", args)
				askFailure = failure
				asks = sessionList(found, "data", sessionAsk, sessionNowBudget)
			}
		})
		for i, read := range reads {
			run(func() { replies[i].data, replies[i].failure = req.signal(ctx, read.tool, read.args) })
		}
	}
	wg.Wait()
	stopped := refused()
	unavailable := func(failure mcpFailure) approval.Object {
		if req.signal == nil {
			failure = req.signalFailure
		} else if stopped {
			return nowUnavailable("refused")
		}
		if failure.capability != "" {
			return capabilityUnavailable(failure.capability)
		}
		return nowUnavailable(nowSignalReason(failure))
	}
	if stopped {
		playbook = playbookUnavailable()
		fyis = nil
	}
	if fyis == nil {
		fyis = unavailable(mcpFailure{})
	}
	if health == nil {
		health = nowUnavailable("coverage_unknown")
	}
	if stopped || person == nil {
		person = sessionUnavailable()
		if askFailure.capability != "" || req.signal == nil && req.signalFailure.capability != "" {
			person = unavailable(askFailure)
		}
	}
	if stopped || asks == nil {
		asks = unavailable(askFailure)
	}
	results := make([]approval.Object, len(reads))
	for i, read := range reads {
		budget := sessionNowBudget
		// Reuse the original four list slots; debit only the bytes used by
		// local metadata and loops, and keep the open asks slot intact.
		local := sessionSize(health)
		switch read.tool {
		case "get_queue":
			budget -= local / 2
		case "get_project":
			budget -= (local + 1) / 2
		}
		results[i] = sessionList(replies[i].data, read.key, read.project, budget)
		if results[i] == nil || stopped {
			results[i] = unavailable(replies[i].failure)
		}
	}
	// Runs keep the fourth original list slot, less the bytes used by FYIs.
	if runs == nil {
		runs = nowUnavailable("socket_error")
	} else if items, ok := runs["items"].([]approval.Object); ok {
		more := runs["items_truncated"] == true
		runs = approval.Object{}
		sessionPutList(runs, "items", items, sessionNowBudget-sessionSize(fyis), more)
	}
	// Loops share that slot: they get what FYIs and runs leave, up to five rows.
	if loops == nil {
		loops = nowUnavailable("socket_error")
	} else if items, ok := loops["items"].([]approval.Object); ok {
		more := loops["items_truncated"] == true
		loops = approval.Object{}
		room := sessionNowBudget - sessionSize(fyis) - sessionSize(runs) - len(`,"loops":`)
		sessionPutList(loops, "items", items, min(sessionLoopsBudget, room), more)
	}
	now := sessionNow{fyis, health, asks, results[0], results[1], runs, loops}
	sessionPutHandlerTypes(machine, types, 620)
	if settings == nil {
		machine["run_settings"] = sessionUnavailable()
	} else {
		sessionPutList(machine, "models", settings.Models, 760, false)
		sessionPutList(machine, "checkouts", settings.Checkouts, sessionMachineBudget, false)
	}
	out := approval.Object{"playbook": playbook, "person": person, "machine": machine, "now": now}
	if !stopped && person["instructions_truncated"] == true {
		// Widen only into room the assembled session leaves; never trim another section for it.
		if room := sessionLimit - (sessionSize(out) - sessionSize(person)); room > sessionPersonBudget {
			if wide := sessionPerson(instructions, min(room, sessionPersonWideBudget)); wide != nil {
				out["person"] = wide
			}
		}
	}
	return out
}

// Struct order keeps unread release changes first in the MCP text block.
type sessionNow struct {
	ReleaseFYIs approval.Object `json:"playbook_fyis"`
	Beacon      approval.Object `json:"beacon"`
	OpenAsks    approval.Object `json:"open_asks"`
	Queue       approval.Object `json:"queue"`
	Projects    approval.Object `json:"projects"`
	Runs        approval.Object `json:"runs"`
	Loops       approval.Object `json:"loops"`
}

var sessionHandle = regexp.MustCompile(`^@[a-z0-9][a-z0-9_.-]{0,127}$`)

func sessionList(reply map[string]any, key string, project func(map[string]any) approval.Object, budget int) approval.Object {
	rows, ok := reply[key].([]any)
	if !ok {
		return nil
	}
	items := []approval.Object{}
	out := approval.Object{}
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
			if title, _ := item["title"].(string); len(title) > sessionTitleLimit {
				item["title"] = sessionTextPrefix(title, sessionTitleLimit)
				out["titles_truncated"] = true
			}
			items = append(items, item)
		}
	}
	// Keep references and statuses ahead of display text. Shorten titles across
	// the page before dropping a row, accounting for JSON escaping.
	probe := approval.Object{"items": items, "items_truncated": true, "titles_truncated": true}
	if sessionSize(probe) > budget {
		titles := make([]string, len(items))
		for i, item := range items {
			titles[i], _ = item["title"].(string)
		}
		setTitles := func(n int) {
			for i, item := range items {
				if title := sessionTextPrefix(titles[i], n); title != "" {
					item["title"] = title
				} else {
					delete(item, "title")
				}
			}
		}
		lo, hi := 0, sessionTitleLimit
		for lo < hi {
			mid := lo + (hi-lo+1)/2
			setTitles(mid)
			if sessionSize(probe) > budget {
				hi = mid - 1
			} else {
				lo = mid
			}
		}
		setTitles(lo)
		for _, title := range titles {
			if len(title) > lo {
				out["titles_truncated"] = true
				break
			}
		}
	}
	sessionPutList(out, "items", items, budget, partial)
	return out
}

func sessionFields(row map[string]any, valueBudget int, keys ...string) (approval.Object, bool) {
	out := approval.Object{}
	partial := false
	for _, key := range keys {
		switch v := row[key].(type) {
		case string:
			text := sessionEncodedPrefix(v, valueBudget, 120)
			out[key] = text
			partial = partial || text != v
		case json.Number, bool:
			if sessionSize(v) <= valueBudget {
				out[key] = v
			} else {
				partial = true
			}
		}
	}
	return out, partial
}

// sessionPerson fills runner instructions first, then machine, then the rest in
// Signal's order. Categories left out or clipped are named, with a pointer to
// the full read; that metadata counts inside the budget.
func sessionPerson(reply map[string]any, budget int) approval.Object {
	rows, ok := reply["instructions"].([]any)
	person, personOK := reply["person"].(map[string]any)
	if !ok || !personOK {
		return nil
	}
	ordered := make([]map[string]any, len(rows))
	for i, raw := range rows {
		if ordered[i], ok = raw.(map[string]any); !ok {
			return nil
		}
	}
	slices.SortStableFunc(ordered, func(a, b map[string]any) int { return sessionCategoryRank(a) - sessionCategoryRank(b) })
	identity, identityPartial := sessionFields(person, 100, "id", "handle", "name")
	base := func() approval.Object {
		out := approval.Object{"person": identity, "instructions_truncated": true}
		if identityPartial {
			out["person_truncated"] = true
		}
		return out
	}
	maxReserve := budget - sessionPriorityFloor(base(), ordered, budget)
	for reserve := 0; ; {
		out := base()
		clipped := sessionFillInstructions(out, ordered, budget-reserve)
		if len(clipped) == 0 {
			delete(out, "instructions_truncated")
			return out
		}
		var names []string
		for _, i := range clipped {
			if category, _ := ordered[i]["category"].(string); category != "" {
				// The same projection as the category field of a listed instruction.
				if name := sessionEncodedPrefix(category, 64, 120); !slices.Contains(names, name) {
					names = append(names, name)
				}
			}
		}
		if len(names) == 0 {
			return out
		}
		out["read"] = "get_instructions"
		out["instructions_clipped"] = names
		over := sessionSize(out) - budget
		if over <= 0 {
			return out
		}
		if reserve >= maxReserve {
			// Runner and machine previews keep their space; list the names that still fit.
			sessionPutList(out, "instructions_clipped", names, budget, false)
			return out
		}
		reserve = min(maxReserve, reserve+over)
	}
}

// sessionPriorityFloor is the fill budget that keeps the previews of the
// leading runner and machine rows, leaving room for the clipping metadata with
// an empty, truncated category list. Category names never evict these previews.
func sessionPriorityFloor(out approval.Object, rows []map[string]any, budget int) int {
	meta := approval.Object{"read": "get_instructions", "instructions_clipped": []string{}, "instructions_clipped_truncated": true}
	probe := maps.Clone(out)
	maps.Copy(probe, meta)
	instructions := []approval.Object{}
	for _, row := range rows[:min(len(rows), sessionInstructionRows)] {
		if sessionCategoryRank(row) > 1 {
			break
		}
		item, _, _ := sessionInstructionPreview(row)
		probe["instructions"] = append(instructions, item)
		if sessionSize(probe) > budget {
			break
		}
		instructions = append(instructions, item)
	}
	out["instructions"] = instructions
	return sessionSize(out)
}

// sessionInstructionPreview projects a row with a short text preview.
func sessionInstructionPreview(row map[string]any) (approval.Object, bool, string) {
	item, fieldsPartial := sessionFields(row, 64, "id", "event_id", "category", "scope", "said_at", "set_at")
	text, hasText := row["text"].(string)
	if hasText {
		item["text"] = sessionEncodedPrefix(text, 48, 900)
	}
	return item, fieldsPartial, text
}

func sessionCategoryRank(row map[string]any) int {
	switch row["category"] {
	case "runner":
		return 0
	case "machine":
		return 1
	}
	return 2
}

// sessionFillInstructions reserves a short preview for each row that fits in
// order, then uses any remaining bytes to expand those previews. One long entry
// cannot consume all the space before the next entry is considered. It returns,
// in order, the rows left out or clipped.
func sessionFillInstructions(out approval.Object, rows []map[string]any, budget int) []int {
	instructions := []approval.Object{}
	var sourceTexts []string
	var clipped []int
	out["instructions"] = instructions
	for i, row := range rows[:min(len(rows), sessionInstructionRows)] {
		item, fieldsPartial, text := sessionInstructionPreview(row)
		candidate := append(instructions, item)
		out["instructions"] = candidate
		if sessionSize(out) > budget {
			out["instructions"] = instructions
			break
		}
		instructions = candidate
		sourceTexts = append(sourceTexts, text)
		if fieldsPartial {
			clipped = append(clipped, i)
		}
	}
	remaining := budget - sessionSize(out)
	for i, item := range instructions {
		preview, ok := item["text"].(string)
		if !ok {
			continue
		}
		text := sourceTexts[i]
		previewSize := sessionSize(preview)
		prefix := sessionEncodedPrefix(text, previewSize+remaining, 900)
		item["text"] = prefix
		remaining -= sessionSize(prefix) - previewSize
		if prefix != text && !slices.Contains(clipped, i) {
			clipped = append(clipped, i)
		}
	}
	slices.Sort(clipped)
	for i := len(instructions); i < len(rows); i++ {
		clipped = append(clipped, i)
	}
	return clipped
}

const sessionTitleLimit = 96

func sessionFirstText(values ...any) string {
	for _, v := range values {
		if text, ok := v.(string); ok && text != "" {
			return text
		}
	}
	return ""
}

func sessionDigestRow(ref, title, status string) approval.Object {
	if ref == "" {
		return nil
	}
	out := approval.Object{"ref": ref} // a follow-up needs the full identifier, not a clipped prefix
	if title != "" {
		out["title"] = title
	}
	if status != "" {
		out["status"] = sessionTextPrefix(status, 24)
	}
	return out
}

func sessionAsk(row map[string]any) approval.Object {
	event, _ := row["event"].(map[string]any)
	thread, _ := row["thread"].(map[string]any)
	return sessionDigestRow(sessionFirstText(thread["id"], event["id"]), sessionFirstText(thread["title"], event["title"]), "open")
}

func sessionQueue(row map[string]any) approval.Object {
	thread, _ := row["thread"].(map[string]any)
	triage, _ := row["triage"].(map[string]any)
	return sessionDigestRow(sessionFirstText(thread["id"], thread["subject"]), sessionFirstText(thread["title"]), sessionFirstText(triage["priority"], triage["status"], "open"))
}

func sessionProject(row map[string]any) approval.Object {
	if row["status"] != "active" {
		return nil
	}
	thread, _ := row["thread"].(map[string]any)
	return sessionDigestRow(sessionFirstText(row["slug"], row["subject"], thread["id"]), sessionFirstText(row["title"], thread["title"]), "active")
}

// Beacon's own runs come from the local journal through the scoped socket, not
// from Signal. Only identifiers, configured names, a fixed state and times pass.
func sessionRuns(ctx context.Context, dir string, call sessionSocket) approval.Object {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	wire, err := call(ctx, dir, approval.Object{"op": "recent-runs"}, 0)
	if err != nil {
		return nowUnavailable("socket_error")
	}
	reply, err := approval.ParseObject(wire)
	if err != nil {
		return nowUnavailable("socket_error")
	}
	if reply["error"] == "forbidden" {
		return nowUnavailable("refused")
	}
	rows, ok := reply["runs"].([]any)
	more, moreOK := reply["more"].(bool)
	if !ok || !moreOK || len(rows) > sessionPage {
		return nowUnavailable("socket_error")
	}
	items := make([]approval.Object, 0, len(rows))
	for _, raw := range rows {
		item := sessionRunRow(raw)
		if item == nil {
			return nowUnavailable("socket_error")
		}
		items = append(items, item)
	}
	out := approval.Object{"items": items}
	if more {
		out["items_truncated"] = true
	}
	return out
}

// sessionLoopsBudget bounds now.loops: at most five rows of IDs, numbers and fixed codes.
const (
	sessionLoopsBudget = 480
	sessionLoopsLimit  = 5
)

// Beacon's review loops come from the local journal through the scoped socket. Only the loop's
// proposal ID, PR number, phase, round and whether it needs the person pass: no report, prompt or path.
func sessionLoops(ctx context.Context, dir string, call sessionSocket) approval.Object {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	wire, err := call(ctx, dir, approval.Object{"op": "recent-loops"}, 0)
	if err != nil {
		return nowUnavailable("socket_error")
	}
	reply, err := approval.ParseObject(wire)
	if err != nil {
		return nowUnavailable("socket_error")
	}
	if reply["error"] == "forbidden" {
		return nowUnavailable("refused")
	}
	rows, ok := reply["loops"].([]any)
	more, moreOK := reply["more"].(bool)
	if !ok || !moreOK || len(rows) > sessionLoopsLimit {
		return nowUnavailable("socket_error")
	}
	items := make([]approval.Object, 0, len(rows))
	for _, raw := range rows {
		row, _ := raw.(approval.Object)
		id, _ := row["id"].(string)
		round, roundOK := row["round"].(int64)
		needs, needsOK := row["needs_you"].(bool)
		pr, prOK := row["pr"].(int64)
		phase, phaseOK := row["phase"].(string)
		if approval.CheckKeys(row, "", "id", "pr", "phase", "round", "needs_you") != nil || len(row) != 5 || !approval.ValidID(id, "apr") ||
			!roundOK || round < 0 || round > 20 || !needsOK || !(prOK && pr > 0 || row["pr"] == nil) ||
			!(phaseOK && slices.Contains(approval.ReviewLoopPhases, phase) || row["phase"] == nil) {
			return nowUnavailable("socket_error")
		}
		items = append(items, approval.Object{"id": id, "pr": row["pr"], "phase": row["phase"], "round": round, "needs_you": needs})
	}
	out := approval.Object{"items": items}
	if more {
		out["items_truncated"] = true
	}
	return out
}

func sessionRunRow(raw any) approval.Object {
	row, _ := raw.(approval.Object)
	runner, _ := row["runner_id"].(string)
	proposal, _ := row["proposal_id"].(string)
	state, _ := row["state"].(string)
	if approval.CheckKeys(row, "", "runner_id", "proposal_id", "checkout", "model", "state", "started_at", "ended_at") != nil ||
		!approval.ValidID(runner, "run") || !approval.ValidID(proposal, "apr") {
		return nil
	}
	ended := false
	switch state {
	case "running", "waiting", "stalled":
	case "finished", "failed":
		ended = true
	default:
		return nil
	}
	out := approval.Object{"runner_id": runner, "proposal_id": proposal, "state": state}
	for _, key := range []string{"checkout", "model"} {
		if v, present := row[key]; present {
			text, ok := v.(string)
			if !ok || text == "" || len(text) > 256 || !utf8.ValidString(text) {
				return nil
			}
			out[key] = text
		}
	}
	for key, want := range map[string]bool{"started_at": true, "ended_at": ended} {
		v, present := row[key]
		text, _ := v.(string)
		if present != want {
			return nil
		}
		if present {
			if _, err := time.Parse(time.RFC3339, text); err != nil {
				return nil
			}
			out[key] = text
		}
	}
	return out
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

// The budget includes the JSON string quotes and all escaping performed by
// json.Marshal, including HTML-sensitive characters and control characters.
func sessionEncodedPrefix(text string, budget, rawLimit int) string {
	text = sessionTextPrefix(text, rawLimit)
	if sessionSize(text) <= budget {
		return text
	}
	lo, hi := 0, len(text)
	for lo < hi {
		mid := lo + (hi-lo+1)/2
		if sessionSize(sessionTextPrefix(text, mid)) > budget {
			hi = mid - 1
		} else {
			lo = mid
		}
	}
	return sessionTextPrefix(text, lo)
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
