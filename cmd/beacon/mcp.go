package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/vault"
)

const (
	mcpPairAgain = "Beacon's Signal assistant is not connected. Run `beacon setup --pair`, then restart this MCP server."
	mcpRetry     = "Beacon could not reach Signal for assistant verification. Beacon will try again on the next request."
	mcpNoAnswer  = "Signal returned no answer for this request"
	mcpLineLimit = 1 << 20
	mcpBodyLimit = 8 << 20
	mcpWorkers   = 16
	// Signal's get_state/read_log can wait 30s. Give the complete HTTP round trip
	// 45s so it can return before the app's 60s call budget.
	mcpTimeout = 45 * time.Second
)

// Stable error.data.reason values. Signal's own JSON-RPC errors do not get one added.
const (
	mcpNotPaired        = "not_paired"
	mcpIdentityMismatch = "identity_mismatch"
	mcpUnauthorized     = "signal_unauthorized"
	mcpUnreachable      = "signal_unreachable"
	mcpConflict         = "conflict"
	mcpInvalidRequest   = "invalid_request"
	mcpResponseError    = "signal_response_error"
)

type mcpFailure struct {
	reason     string
	status     int
	capability string // local missing-capability diagnostic, never supplied by an MCP reply
}

func mcpCapabilityFailure(name string) mcpFailure {
	return mcpFailure{reason: approval.SignalCapabilityMissing, capability: name}
}

// Only transport authentication and an explicit mismatch from assistant
// verification establish a pairing failure. Tool errors never do, even when
// their JSON carries an HTTP status.
func (failure mcpFailure) evictsPlaybook() bool {
	return failure.reason == mcpIdentityMismatch ||
		failure.reason == mcpUnauthorized && failure.status == http.StatusUnauthorized
}

func mcpHTTPFailure(status int) mcpFailure {
	reason := mcpResponseError
	switch {
	case status == http.StatusUnauthorized:
		reason = mcpUnauthorized
	case status >= 500 && status < 600:
		reason = mcpUnreachable
	}
	return mcpFailure{reason: reason, status: status}
}

func (a *app) cmdMCP(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("beacon mcp", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	state := fs.String("state-dir", "", "Beacon state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("beacon mcp takes no positional arguments")
	}
	// A process must stop even when the app leaves stdio open or stops reading.
	// The command owns its workers and key until they finish or the process exits.
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.serveMCP(ctx, *state)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return nil
}

func (a *app) mcpCredential(ctx context.Context, state string) (playbookBinding, keychain.Secret, mcpFailure) {
	dir, err := localstate.Dir(state, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return playbookBinding{}, keychain.Secret{}, mcpFailure{reason: mcpNotPaired}
		}
		return playbookBinding{}, keychain.Secret{}, mcpFailure{reason: mcpConflict}
	}
	settings, err := actionexec.LoadSettings(dir)
	if err != nil {
		return playbookBinding{}, keychain.Secret{}, mcpFailure{reason: mcpConflict}
	}
	s := settings.Signal
	if s == nil || s.Paired() && s.AssistantActor() == "" {
		return playbookBinding{}, keychain.Secret{}, mcpFailure{reason: mcpNotPaired}
	}
	binding := playbookBinding{s.Origin, s.Person, s.AssistantActor()}
	if name := binding.capabilities(dir).MissingFor("assistant_proxy"); name != "" {
		return binding, keychain.Secret{}, mcpCapabilityFailure(name)
	}
	actor, key, err := mcpReadAssistant(ctx, func() (string, keychain.Secret, error) {
		if s.Paired() {
			actor := s.AssistantActor()
			key, err := keychain.ReadSignalAssistant(ctx, dir, s.Origin, s.Person, actor)
			return actor, key, err
		}
		return keychain.ReadLegacySignalAssistant(ctx, dir, s.Origin, s.Person, s.Actor)
	})
	if err != nil {
		if errors.Is(err, keychain.ErrNotFound) || errors.Is(err, os.ErrNotExist) || errors.Is(err, vault.ErrKeyMissing) {
			return binding, key, mcpFailure{reason: mcpNotPaired}
		}
		return binding, key, mcpFailure{reason: mcpConflict}
	}
	binding.Assistant = actor
	err = actionexec.CheckSignalAssistant(ctx, s.Origin, s.Person, actor, key, a.transport)
	var status actionexec.SignalCheckHTTPError
	var mismatch actionexec.SignalIdentityMismatch
	switch {
	case err == nil:
		return binding, key, mcpFailure{}
	case errors.As(err, &status):
		return binding, key, mcpHTTPFailure(status.Status)
	case errors.As(err, &mismatch):
		return binding, key, mcpFailure{reason: mcpIdentityMismatch}
	case errors.Is(err, actionexec.ErrSignalCheckResponse):
		return binding, key, mcpFailure{reason: mcpResponseError}
	default:
		return binding, key, mcpFailure{reason: mcpUnreachable}
	}
}

func mcpReadAssistant(ctx context.Context, read func() (string, keychain.Secret, error)) (string, keychain.Secret, error) {
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return "", keychain.Secret{}, err
		}
		actor, key, err := read()
		// A concurrent atomic replacement can fail the generation check (conflict), or
		// leave a just-opened descriptor with zero links (not private). Allow three reads,
		// redoing all vault checks each time. A permanent conflict still fails closed.
		if attempt == 3 || !errors.Is(err, vault.ErrConflict) && !errors.Is(err, approval.ErrPrivate) {
			return actor, key, err
		}
		key.Clear()
	}
}

type mcpForwarder struct {
	client   *http.Client
	endpoint string
	key      keychain.Secret
	out, err io.Writer

	ctx          context.Context // canceled on 401 as well as process shutdown
	local        context.Context // canceled only on process shutdown
	state        string
	binding      playbookBinding // only the serial stdio reader sets this
	cancel       context.CancelFunc
	refused      chan struct{}
	refusal      mcpFailure // published by closing refused; immutable afterward
	once         sync.Once
	outMu        sync.Mutex
	errMu        sync.Mutex
	protoMu      sync.RWMutex
	version      string
	signalStatus signalObservation // guarded by protoMu; server assertions, not local facts
	socket       sessionSocket     // fixture seam for session scope and runs; nil uses the action socket
	// Only the serial stdio reader sets these; workers receive a snapshot with each request.
	clientName, agent string
}

func (a *app) serveMCP(ctx context.Context, state string) {
	httpCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	f := mcpForwarder{out: a.stdout, err: a.stderr,
		ctx: httpCtx, cancel: cancel, refused: make(chan struct{}), local: ctx, state: state, socket: a.sessionSocket}
	defer func() {
		if f.client != nil {
			f.client.CloseIdleConnections()
		}
		f.key.Clear()
	}()

	lines := make(chan mcpLine)
	go mcpReadLines(ctx, a.stdin, lines)
	jobs := make(chan mcpRequest)
	var workers sync.WaitGroup
	workers.Add(mcpWorkers)
	for range mcpWorkers {
		go func() {
			defer workers.Done()
			for request := range jobs {
				if ctx.Err() != nil {
					request.session.scope.stop()
					return
				}
				f.handle(request)
				request.session.scope.stop() // a no-op unless the call was answered without it
			}
		}()
	}
	defer func() {
		close(jobs)
		workers.Wait() // drain complete lines at EOF, unlike cancellation
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case line, ok := <-lines:
			if !ok || ctx.Err() != nil {
				return
			}
			request, ok := f.parse(line)
			if !ok {
				continue
			}
			for _, d := range request.decorate {
				if d.initialize {
					request.start = f.personalSession()
					break // only one lookup even for a batch of initialize requests
				}
			}
			// Signal admission is serial: no worker forwards a request until both identity
			// reads pass. A temporary failure is answered before the next request tries again.
			if request.session.call {
				request.session.deadline = time.Now().Add(sessionTimeout)
				if request.session.status {
					params := request.local["params"].(map[string]any)
					if args, err := mcpLocalArgs(request.body, params); err == nil && len(args) == 0 {
						request.session.statusDir = f.personalSessionDir(f.local)
					}
					request.session.call = request.session.statusDir != "" // no cold verification for refused local calls
				}
				if request.session.start && sessionStartValid(request) {
					request.session.scope = f.startSessionScope(request.session.deadline)
				}
			}
			var failure mcpFailure
			if (request.local == nil || request.session.call) && f.client == nil && !f.isRefused() {
				failure = a.connectMCP(&f, state, request.session.call)
				switch failure.reason {
				case mcpNotPaired, mcpIdentityMismatch, mcpUnauthorized, mcpConflict:
					f.refuse(failure)
				}
				if ctx.Err() != nil {
					request.session.scope.stop()
					return
				}
				switch failure.reason {
				case mcpUnreachable, mcpResponseError:
					if !request.session.call {
						f.failed(request, failure, mcpRetry, nil)
						continue
					}
				case approval.SignalCapabilityMissing:
					if !request.session.call {
						f.failed(request, failure, "Signal assistant connection unavailable.", nil)
						continue
					}
				}
			}
			if request.session.call {
				request.session.playbook.binding = f.binding
				request.session.playbook.offline = failure.reason == mcpUnreachable
				request.session.playbook.refused = f.isRefused
				request.session.signalFailure = failure
				if f.isRefused() {
					request.session.signalFailure = f.refusal
				} else if f.client != nil {
					request.session.signal = f.sessionSignalReply
					request.session.playbook.read = f.sessionSignalReply
				}
			}
			select {
			case jobs <- request:
			case <-ctx.Done():
				request.session.scope.stop()
				return
			}
		}
	}
}

func (a *app) connectMCP(f *mcpForwarder, state string, session bool) mcpFailure {
	ctx := f.ctx
	if session {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, sessionTimeout/2)
		defer cancel()
	}
	binding, key, failure := a.mcpCredential(ctx, state)
	f.binding = binding
	if failure.reason != "" {
		key.Clear()
		return failure
	}
	host, err := actionexec.SignalMCPEgress(binding.Origin)
	if err != nil {
		key.Clear()
		return mcpFailure{reason: mcpConflict}
	}
	transport := a.transport
	if transport == nil {
		transport = egress.Transport
	}
	hosts := []string{host.Address}
	f.client = &http.Client{Transport: egress.Guard(hosts, transport(hosts)), Timeout: mcpTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	f.endpoint = binding.Origin + actionexec.SignalMCPPath
	f.outMu.Lock() // a local tool can reply while Signal verification completes
	f.key = key
	f.outMu.Unlock()
	return mcpFailure{}
}

type mcpLine struct {
	body     []byte
	tooLarge bool
}

func mcpReadLines(ctx context.Context, r io.Reader, lines chan<- mcpLine) {
	defer close(lines)
	in := bufio.NewReader(r)
	for ctx.Err() == nil {
		var line mcpLine
		var err error
		for {
			var piece []byte
			piece, err = in.ReadSlice('\n')
			piece = bytes.TrimSuffix(piece, []byte("\n"))
			if len(line.body)+len(piece) > mcpLineLimit {
				line.body, line.tooLarge = nil, true
			}
			if !line.tooLarge {
				line.body = append(line.body, piece...)
			}
			if !errors.Is(err, bufio.ErrBufferFull) || ctx.Err() != nil {
				break
			}
		}
		// Do not send a partial line after a read error other than EOF.
		if err != nil && !errors.Is(err, io.EOF) {
			return
		}
		if len(line.body) != 0 || line.tooLarge {
			select {
			case lines <- line:
			case <-ctx.Done():
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (f *mcpForwarder) emit(message any) {
	// Replies are decoded before re-encoding, so a JSON-escaped echo of the ASCII
	// bearer also becomes visible to the redactor. No upstream bytes are printed raw.
	b, err := json.Marshal(message)
	if err != nil {
		return
	}
	f.outMu.Lock()
	defer f.outMu.Unlock()
	_, _ = f.out.Write(append(f.key.Redact(b), '\n'))
}

func (f *mcpForwarder) note(message string) {
	f.errMu.Lock()
	defer f.errMu.Unlock()
	fmt.Fprintf(f.err, "beacon mcp: %s\n", message) // callers use fixed text and numeric status only
}

func (f *mcpForwarder) refuse(failure mcpFailure) {
	f.once.Do(func() {
		f.refusal = failure
		close(f.refused)
		f.cancel()
		if failure.evictsPlaybook() {
			f.evictPlaybook()
		}
		f.note(mcpPairAgain)
	})
}

func (f *mcpForwarder) evictPlaybook() {
	if !f.binding.valid() {
		return
	}
	if dir, err := localstate.Dir(f.state, false); err == nil {
		playbookReader{dir: dir, binding: f.binding}.evict()
	}
}

func (f *mcpForwarder) isRefused() bool {
	select {
	case <-f.refused:
		return true
	default:
		return false
	}
}

func (f *mcpForwarder) rpcError(id any, code int, message string, failure mcpFailure, data map[string]any) {
	if data == nil {
		data = make(map[string]any, 2)
	}
	data["reason"] = failure.reason
	if failure.capability != "" {
		data["capability"] = failure.capability
	}
	if failure.status != 0 {
		data["status"] = failure.status
	}
	body := map[string]any{"code": code, "message": message, "data": data}
	f.emit(map[string]any{"jsonrpc": "2.0", "id": id, "error": body})
}

func (f *mcpForwarder) failed(request mcpRequest, failure mcpFailure, message string, details map[string]any) {
	canceled := f.ctx.Err() != nil
	if f.isRefused() {
		failure = f.refusal
		message, details = mcpPairAgain, nil
	} else if canceled {
		return
	} else if failure.capability != "" {
		f.note(approval.MissingCapability(failure.capability).Error())
	} else if failure.status != 0 {
		f.note(fmt.Sprintf("Signal /mcp answered HTTP %d", failure.status))
	} else {
		f.note("Signal /mcp could not be reached")
	}
	if local := localMCPDiscovery(request, failure); local != nil {
		f.learn(local)
		f.emit(local)
		return
	}
	for _, id := range request.ids {
		f.rpcError(id, -32000, message, failure, details)
	}
}

func mcpDecode(b []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber() // preserve ids and numbers, including those outside float64 precision
	var value, extra any
	if dec.Decode(&value) != nil || dec.Decode(&extra) != io.EOF {
		return nil, false
	}
	return value, true
}

type mcpRequest struct {
	body     []byte
	ids      []any
	batch    bool
	local    map[string]any
	session  sessionRequest
	agent    string
	start    bool
	decorate map[any]mcpDecoration
	ask      any // the JSON-RPC ID of a single ask_question call, to report the question it creates
}

func (f *mcpForwarder) parse(line mcpLine) (mcpRequest, bool) {
	if line.tooLarge {
		f.rpcError(nil, -32600, "MCP input line exceeds the size limit", mcpFailure{reason: mcpInvalidRequest}, nil)
		return mcpRequest{}, false
	}
	if len(bytes.TrimSpace(line.body)) == 0 {
		return mcpRequest{}, false
	}
	value, ok := mcpDecode(line.body)
	if !ok {
		f.rpcError(nil, -32700, "Parse error", mcpFailure{reason: mcpInvalidRequest}, nil)
		return mcpRequest{}, false
	}
	messages, batch := value.([]any)
	if !batch {
		messages = []any{value}
	}
	if len(messages) == 0 {
		f.rpcError(nil, -32600, "Invalid Request", mcpFailure{reason: mcpInvalidRequest}, nil)
		return mcpRequest{}, false
	}
	request := mcpRequest{body: line.body, batch: batch}
	for _, message := range messages {
		m, ok := message.(map[string]any)
		if !ok {
			f.rpcError(nil, -32600, "Invalid Request", mcpFailure{reason: mcpInvalidRequest}, nil)
			return mcpRequest{}, false
		}
		var family string
		if m["method"] == "tools/call" {
			params, _ := m["params"].(map[string]any)
			name, _ := params["name"].(string)
			args, _ := params["arguments"].(map[string]any)
			if normalizeMCPTool(name) == "ask_question" && !batch {
				request.ask = mcpID(m["id"])
			}
			if name == "record_event" && mcpPlaybookWrite(args) {
				f.rpcError(m["id"], -32602, "Shared playbook confirmations, declines, passkey withdrawals, restores and owner changes require Beacon browser review.", mcpFailure{reason: mcpInvalidRequest}, nil)
				return mcpRequest{}, false
			}
			family = mcpLocalToolFamily(name)
		} else if isMCPStartPrompt(m) {
			family = "session"
		}
		if family != "" {
			if batch {
				label := family + " tools"
				if family == "session" {
					label += " and prompts"
				}
				f.rpcError(nil, -32600, "Beacon "+label+" require a single MCP request", mcpFailure{reason: mcpInvalidRequest}, nil)
				return mcpRequest{}, false
			}
			request.local = m
			request.agent = f.agent
			if request.agent == "" {
				request.agent = mcpDefaultAgent
			}
			if family == "session" {
				request.session.client = f.clientName
				// Local notifications and malformed envelopes are dropped or refused
				// by handleLocalTool; they must not start cold Signal verification.
				request.session.call = !isMCPStartPrompt(m) && mcpRPCObject(m) && mcpID(m["id"]) != nil
				params, _ := m["params"].(map[string]any)
				name, _ := params["name"].(string)
				request.session.status = normalizeMCPTool(name) == mcpGetSystemStatus
				request.session.start = request.session.call && normalizeMCPTool(name) == mcpStartSession
			}
		}
		if method, ok := m["method"]; ok && m["id"] != nil {
			request.ids = append(request.ids, m["id"])
			id := mcpID(m["id"])
			if id != nil && (method == "initialize" || method == "tools/list" || method == "prompts/list") {
				if request.decorate == nil {
					request.decorate = make(map[any]mcpDecoration)
				}
				params, _ := m["params"].(map[string]any)
				cursor, _ := params["cursor"].(string)
				protocol, _ := params["protocolVersion"].(string)
				if method == "initialize" && !batch && protocol != "" && f.agent == "" && mcpRPCObject(m) {
					f.clientName, f.agent = mcpInitializeClient(params)
				}
				request.decorate[id] = mcpDecoration{initialize: method == "initialize", prompts: method == "prompts/list", firstPage: cursor == "", protocol: protocol}
			}
		}
	}
	return request, true
}

func (f *mcpForwarder) handle(request mcpRequest) {
	if request.local != nil {
		if isMCPStartPrompt(request.local) {
			f.handleMCPStartPrompt(request.local)
		} else {
			f.handleLocalTool(request)
		}
		return
	}
	if f.isRefused() {
		f.failed(request, mcpFailure{}, mcpPairAgain, nil)
		return
	}
	f.forward(request)
}

func (f *mcpForwarder) forward(request mcpRequest) {
	ids := request.ids
	res, err := f.signalPost(f.ctx, request.body)
	if err != nil {
		var missing approval.MissingCapability
		if errors.As(err, &missing) {
			f.failed(request, mcpCapabilityFailure(string(missing)), "Signal assistant connection unavailable.", nil)
			return
		}
		if f.isRefused() {
			f.failed(request, mcpFailure{}, mcpPairAgain, nil)
			return
		}
		f.failed(request, mcpFailure{reason: mcpUnreachable}, "Signal /mcp could not be reached", nil)
		return
	}
	defer res.Body.Close()
	status := res.StatusCode
	if f.isRefused() || f.ctx.Err() != nil {
		f.failed(request, mcpFailure{}, mcpPairAgain, nil)
		return
	}
	if len(ids) == 0 {
		return
	}
	failure := mcpHTTPFailure(status)
	if status == http.StatusAccepted {
		f.failed(request, failure, mcpNoAnswer, nil)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, mcpBodyLimit+1))
	if err != nil || len(raw) > mcpBodyLimit {
		if err != nil {
			failure.reason = mcpUnreachable
		}
		f.failed(request, failure, "Signal /mcp response could not be read within its limits", nil)
		return
	}
	if f.isRefused() || f.ctx.Err() != nil {
		f.failed(request, mcpFailure{}, mcpPairAgain, nil)
		return
	}
	if status < 200 || status >= 300 {
		f.httpError(raw, failure, res.Header.Get("Retry-After"), request)
		return
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		f.failed(request, failure, mcpNoAnswer, nil)
		return
	}
	kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	answers, ok := mcpAnswers(raw, kind == "text/event-stream")
	if !ok {
		f.failed(request, failure, "Signal /mcp response was not JSON-RPC", nil)
		return
	}
	if f.isRefused() || f.ctx.Err() != nil {
		f.failed(request, mcpFailure{}, mcpPairAgain, nil)
		return
	}
	for _, answer := range answers {
		if m, ok := answer.(map[string]any); ok && len(ids) == 1 && mcpID(m["id"]) == mcpID(ids[0]) && m["error"] != nil && m["method"] == nil && !mixedMCPReply(m) {
			if local := localMCPDiscovery(request, failure); local != nil {
				f.learn(local)
				f.emit(local)
				continue
			}
		}
		decorateMCP(answer, request.decorate, request.start)
		f.learnSignalInitialize(answer, request.decorate)
		f.learn(answer)
		f.emit(answer)
		if m, ok := answer.(map[string]any); ok && request.ask != nil && mcpID(m["id"]) == request.ask {
			if id := askedQuestionID(m["result"]); id != "" {
				go f.reportQuestion(id)
			}
		}
	}
	if missing := mcpMissingIDs(ids, answers); len(missing) > 0 {
		request.ids = missing
		f.failed(request, failure, mcpNoAnswer, nil)
	}
}

// Both app forwarding and Beacon's fixed session reads use the same verified
// client, egress guard, assistant authorization, protocol header and 401 latch.
func (f *mcpForwarder) signalPost(ctx context.Context, body []byte) (*http.Response, error) {
	if name := f.binding.capabilities(f.state).MissingFor("assistant_proxy"); name != "" {
		return nil, approval.MissingCapability(name)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, f.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.GetBody = nil // do not replay requests
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("User-Agent", buildinfo.UserAgent(buildinfo.Assistant))
	f.protoMu.RLock()
	version := f.version
	f.protoMu.RUnlock()
	if version != "" {
		r.Header.Set("MCP-Protocol-Version", version)
	}
	f.key.Authorize(r.Header)
	if f.isRefused() || f.ctx.Err() != nil {
		return nil, context.Canceled
	}
	res, err := f.client.Do(r)
	if err == nil && res.StatusCode == http.StatusUnauthorized {
		f.refuse(mcpHTTPFailure(res.StatusCode))
	}
	if err == nil && res.StatusCode == http.StatusNotFound {
		caps := f.binding.capabilities(f.state)
		if caps.Compatible() && caps.Has("assistant.mcp") {
			if dir, err := localstate.Dir(f.state, false); err == nil {
				signalPeer404(dir, f.binding.Origin, f.binding.Person, "assistant_proxy")
			}
		}
	}
	return res, err
}

func (f *mcpForwarder) httpError(raw []byte, failure mcpFailure, retry string, request mcpRequest) {
	if f.isRefused() {
		f.failed(request, mcpFailure{}, mcpPairAgain, nil)
		return
	}
	value, _ := mcpDecode(raw)
	body, _ := value.(map[string]any)
	ids := request.ids
	if mcpRPCObject(body) && mixedMCPReply(body) {
		for _, id := range ids {
			f.rpcError(id, -32000, mcpMixedReplyMessage, mcpFailure{reason: mcpResponseError, status: failure.status}, nil)
		}
		return
	}
	if local := localMCPDiscovery(request, failure); local != nil {
		f.learn(local)
		f.emit(local)
		return
	}
	details := make(map[string]any, 4)
	if detail, ok := body["error"].(map[string]any); ok {
		if mcpRPCObject(body) {
			if upstreamID := mcpID(body["id"]); len(ids) == 1 && upstreamID != nil && upstreamID == ids[0] {
				f.emit(body)
				return
			}
			for _, id := range ids {
				body["id"] = id
				f.emit(body)
			}
			return
		}
		details["error"] = detail
	}
	if retry != "" {
		details["retry_after"] = retry
	}
	f.failed(request, failure, fmt.Sprintf("Signal /mcp answered HTTP %d", failure.status), details)
}

const mcpMixedReplyMessage = "Signal /mcp returned both result and error"

func mixedMCPReply(m map[string]any) bool {
	_, result := m["result"]
	_, rpcErr := m["error"]
	return result && rpcErr
}

func mcpRPCObject(value any) bool {
	m, ok := value.(map[string]any)
	return ok && m["jsonrpc"] == "2.0"
}

// mcpID provides a comparable key for an ID from mcpDecode, keeping numbers exact
// and distinct from strings. Unrecognized IDs cannot satisfy a pending request.
func mcpID(value any) any {
	switch value.(type) {
	case string, json.Number:
		return value
	default:
		return nil
	}
}

func mcpMissingIDs(ids, answers []any) []any {
	if len(answers) == 0 {
		return ids
	}
	pending := make(map[any]struct{}, len(ids))
	for _, id := range ids {
		pending[mcpID(id)] = struct{}{}
	}
	var markAnswered func(any)
	markAnswered = func(message any) {
		switch m := message.(type) {
		case []any:
			for _, item := range m {
				markAnswered(item)
			}
		case map[string]any:
			if _, method := m["method"]; method {
				return // a server request is not a reply, even if its ID matches
			}
			_, result := m["result"]
			_, hasError := m["error"]
			_, validError := m["error"].(map[string]any)
			if result && !hasError || !result && validError {
				if id := mcpID(m["id"]); id != nil {
					delete(pending, id)
				}
			}
		}
	}
	for _, answer := range answers {
		markAnswered(answer)
	}
	var missing []any
	for _, id := range ids {
		if _, ok := pending[mcpID(id)]; ok {
			missing = append(missing, id)
		}
	}
	return missing
}

func mcpAnswers(raw []byte, events bool) ([]any, bool) {
	var out []any
	add := func(b []byte) bool {
		v, ok := mcpDecode(b)
		if !ok {
			return false
		}
		if batch, ok := v.([]any); ok && len(batch) > 0 {
			for _, item := range batch {
				if !mcpRPCObject(item) {
					return false
				}
			}
		} else if !mcpRPCObject(v) {
			return false
		}
		out = append(out, v)
		return true
	}
	if !events {
		ok := add(raw)
		return out, ok
	}
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	raw = bytes.ReplaceAll(raw, []byte("\r"), []byte("\n"))
	var data []byte
	for line := range bytes.SplitSeq(raw, []byte("\n")) {
		if field, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			data = append(data, bytes.TrimPrefix(field, []byte(" "))...)
			data = append(data, '\n')
		} else if len(bytes.TrimSpace(line)) == 0 && len(data) > 0 {
			if !add(data) {
				return nil, false
			}
			data = data[:0]
		}
	}
	if len(data) > 0 && !add(data) {
		return nil, false
	}
	return out, true
}

func (f *mcpForwarder) learn(answer any) {
	if batch, ok := answer.([]any); ok {
		for _, item := range batch {
			f.learn(item)
		}
		return
	}
	m, _ := answer.(map[string]any)
	result, _ := m["result"].(map[string]any)
	version, _ := result["protocolVersion"].(string)
	if _, err := time.Parse(time.DateOnly, version); err != nil {
		return
	}
	f.protoMu.Lock()
	f.version = version
	f.protoMu.Unlock()
}
