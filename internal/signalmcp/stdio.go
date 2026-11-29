// Package signalmcp serves the local Signal pilot and the opt-in, combined local session host.
package signalmcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
)

const (
	protocol   = "2025-06-18"
	proposeRun = "propose_agent_run"
	getReceipt = "get_run_receipt"
	whatNeeds  = "what_needs_me"
)

type server struct {
	*slot
	host               *hostBinding // nil on the original pilot
	initialized, ready bool
}

// Serve runs one newline-delimited MCP connection. Only complete frames can call a tool.
func Serve(ctx context.Context, in io.Reader, out io.Writer, b Binding, receiptsDir string) error {
	slot, err := openSlot(b, receiptsDir)
	if err != nil {
		return err
	}
	defer slot.lock.Close()
	return (&server{slot: slot}).serve(ctx, in, out)
}

func (s *server) serve(ctx context.Context, in io.Reader, out io.Writer) error {
	r := bufio.NewReaderSize(in, actsocket.FrameMax)
	w := json.NewEncoder(out)
	for ctx.Err() == nil {
		line, err := r.ReadSlice('\n')
		if err == io.EOF {
			return nil // no partial frame at EOF can consume the submission slot
		}
		if err != nil {
			return errors.New("could not read a bounded MCP frame")
		}
		response, err := s.handle(ctx, line)
		if err != nil {
			return err // a receipt write failed; stop rather than continue with an uncertain local state
		}
		if response != nil && w.Encode(response) != nil {
			return errors.New("could not write the MCP reply")
		}
	}
	return nil
}

func rpcError(id any, code int, message string) approval.Object {
	return approval.Object{"jsonrpc": "2.0", "id": id, "error": approval.Object{"code": code, "message": message}}
}

func rpcResult(id, result any) approval.Object {
	return approval.Object{"jsonrpc": "2.0", "id": id, "result": result}
}

func (s *server) handle(ctx context.Context, line []byte) (approval.Object, error) {
	o, err := approval.ParseObject(line)
	if err != nil && !json.Valid(line) {
		return rpcError(nil, -32700, "parse error"), nil
	}
	method, _ := o["method"].(string)
	id, call := o["id"]
	if call {
		switch id.(type) {
		case string, int64:
		default:
			return rpcError(nil, -32600, "invalid request"), nil
		}
	}
	if err != nil || method == "" || o["jsonrpc"] != "2.0" ||
		approval.CheckKeys(o, "", "jsonrpc", "id", "method", "params") != nil {
		return rpcError(nil, -32600, "invalid request"), nil
	}
	params, object := o["params"].(approval.Object)
	if !call {
		if method == "notifications/initialized" && s.initialized {
			s.ready = true
		}
		return nil, nil // never run a tool for a notification
	}
	if _, present := o["params"]; present && !object {
		return rpcError(id, -32602, "invalid params"), nil
	}
	switch method {
	case "initialize":
		if s.initialized {
			return rpcError(id, -32600, "already initialized"), nil
		}
		version, _ := params["protocolVersion"].(string)
		_, client := params["clientInfo"].(approval.Object)
		_, capabilities := params["capabilities"].(approval.Object)
		if version == "" || !client || !capabilities {
			return rpcError(id, -32602, "invalid initialize params"), nil
		}
		s.initialized = true
		name := "beacon-signal-pilot"
		if s.host != nil {
			name = "beacon-local-session-host"
		}
		return rpcResult(id, approval.Object{
			"protocolVersion": protocol,
			"capabilities":    approval.Object{"tools": approval.Object{}},
			"serverInfo":      approval.Object{"name": name, "version": "0.1.0"},
		}), nil
	case "ping":
		return rpcResult(id, approval.Object{}), nil
	case "tools/list", "tools/call":
		if !s.ready {
			return rpcError(id, -32600, "not initialized"), nil
		}
		if method == "tools/list" {
			if approval.CheckKeys(params, "", "_meta") != nil {
				return rpcError(id, -32602, "invalid list params"), nil
			}
			return rpcResult(id, approval.Object{"tools": s.tools()}), nil
		}
		result, err := s.callTool(ctx, params)
		if err != nil {
			return nil, err
		}
		return rpcResult(id, result), nil
	default:
		return rpcError(id, -32601, "method not found"), nil
	}
}
