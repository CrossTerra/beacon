package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

const openCodeSignalFixtureArg = "--opencode-signal-cleanup-fixture"

// Run the real launcher with disposable paths, or re-exec this binary as its
// sandboxed OpenCode stand-in. Only the Unix MCP connection is real; the
// readiness and API responses are fixtures. No installed OpenCode is needed.
func openCodeSignalCleanupFixture(args []string) (bool, error) {
	if len(args) == 4 && args[0] == openCodeSignalFixtureArg {
		a := &app{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr}
		return true, a.launchOpenCodeSignal(context.Background(), args[1], openCodeSignalOptions{
			binary: args[2], binding: args[3], check: true,
		})
	}
	if len(args) < 3 || args[0] != "--log-level" || args[1] != "none" {
		return false, nil
	}
	args = args[2:]
	state := os.Getenv("XDG_STATE_HOME")
	switch {
	case len(args) == 1 && args[0] == "--version":
		_, err := fmt.Fprintln(os.Stdout, "opencode v"+openCodeSignalVersion)
		return true, err
	case len(args) == 6 && args[0] == "serve":
		return true, serveOpenCodeSignalFixture(state, args[5])
	case len(args) == 5 && args[0] == "--server" && args[2] == "api" && args[3] == "get":
		if os.Getenv("OPENCODE_PASSWORD") == "" {
			return true, errors.New("requires a password; set OPENCODE_PASSWORD")
		}
		switch args[4] {
		case "/api/info":
			_, err := fmt.Fprintf(os.Stdout, `{"pid":%s,"version":%q}`, fileText(state, "server.pid"), openCodeSignalVersion)
			return true, err
		case "/api/mcp":
			work, err := os.Getwd()
			if err != nil {
				return true, err
			}
			status := "pending"
			if _, err := os.Stat(filepath.Join(state, "connected")); err == nil {
				status = "connected"
			}
			_, err = fmt.Fprintf(os.Stdout, `{"location":{"directory":%q},"data":[{"name":"signal","status":{"status":%q}}]}`, work, status)
			return true, err
		}
	}
	return true, errors.New("unexpected OpenCode fixture command")
}

func serveOpenCodeSignalFixture(state, port string) error {
	conn, err := net.DialTimeout("unix", os.Getenv("BEACON_SIGNAL_MCP"), 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, pilotInitialize); err != nil {
		return err
	}
	var reply struct{ Result json.RawMessage }
	if err := json.NewDecoder(conn).Decode(&reply); err != nil || len(reply.Result) == 0 {
		return errors.New("fixture did not initialize the private MCP connection")
	}
	if err := fixturePID(state, "server"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(os.Stdout, "{\"url\":\"http://127.0.0.1:%s\"}\n", port); err != nil {
		return err
	}
	// As with serve --stdio, the held stdin pipe bounds the fixture lifetime
	// even if the launcher exits without cleanup.
	_, err = io.Copy(io.Discard, os.Stdin)
	return err
}
