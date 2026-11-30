package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func findConnectCLI(home, name string) string {
	if path, err := exec.LookPath(name); err == nil {
		if abs, err := filepath.Abs(path); err == nil && !containsConnectControl(abs) {
			return abs
		}
	}
	for _, dir := range []string{".opencode/bin", ".local/bin"} {
		path := filepath.Join(home, dir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return path
		}
	}
	return ""
}

// Capture only a bounded prefix; no child output or raw child error is returned
// in a diagnostic. A full buffer must still drain the pipe.
type connectCapture struct{ buf []byte }

func (c *connectCapture) Write(b []byte) (int, error) {
	c.buf = append(c.buf, b[:min(len(b), (64<<10)-len(c.buf))]...)
	return len(b), nil
}

func runConnectCLI(ctx context.Context, home, cli string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, args...)
	cmd.Dir = home
	cmd.WaitDelay = time.Second
	cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "LANG=C", "DISABLE_AUTOUPDATER=1", "DISABLE_TELEMETRY=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "OPENCODE_DISABLE_AUTOUPDATE=1"}
	for _, name := range []string{"XDG_CONFIG_HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "TMPDIR"} {
		if value, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	var stdout, stderr connectCapture
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		why := "could not run"
		var exited *exec.ExitError
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			why = "timed out after 30 seconds"
		case ctx.Err() != nil:
			why = "was cancelled"
		case errors.As(err, &exited):
			why = fmt.Sprintf("failed (exit status %d)", exited.ExitCode())
		}
		return nil, fmt.Errorf("app command %s; review the app's config and try this command by hand: %s", why, connectShellCommand(cli, args))
	}
	return stdout.buf, nil
}

func connectShellCommand(cli string, args []string) string {
	words := append([]string{cli}, args...)
	for i, word := range words {
		words[i] = "'" + strings.ReplaceAll(word, "'", "'\"'\"'") + "'"
	}
	return strings.Join(words, " ")
}

const connectInitialize = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"beacon-connect","version":"1"}}}`

func probeConnectBeacon(ctx context.Context, home, binary string) error {
	return probeConnectBeaconWithin(ctx, home, binary, 15*time.Second)
}

func probeConnectBeaconWithin(ctx context.Context, home, binary string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "mcp")
	cmd.Dir = home
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "LANG=C"}
	cmd.WaitDelay = time.Second
	var stderr connectCapture
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return connectProbeError("")
	}
	defer stdout.Close()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return connectProbeError("")
	}
	defer stdin.Close()
	if cmd.Start() != nil {
		return connectProbeError("")
	}
	stopClosing := context.AfterFunc(ctx, func() { stdout.Close(); stdin.Close() })
	defer stopClosing()
	_, _ = io.WriteString(stdin, connectInitialize+"\n")
	lines := bufio.NewScanner(io.LimitReader(stdout, 1<<20))
	lines.Buffer(make([]byte, 4096), 1<<20)
	var initialized, recognized bool
	var reason string
	for lines.Scan() {
		initialized, reason, recognized = receiveConnectInitialize(lines.Bytes())
		if recognized {
			break
		}
	}
	expired := ctx.Err() != nil
	if initialized && !expired {
		_, err = io.WriteString(stdin, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
		initialized = err == nil
		expired = ctx.Err() != nil
	}
	cancel()
	_ = cmd.Wait()
	if expired {
		return errors.New("the Beacon MCP check did not finish; check your connection to Signal and retry")
	}
	if initialized {
		return nil
	}
	if !recognized {
		for _, line := range bytes.Split(stderr.buf, []byte{'\n'}) {
			if string(line) == `beacon: unknown command "mcp"` {
				return errors.New("the installed Beacon does not have the mcp command; update Beacon, then retry")
			}
		}
	}
	return connectProbeError(reason)
}

func receiveConnectInitialize(line []byte) (initialized bool, reason string, recognized bool) {
	var response struct {
		JSONRPC string
		ID      json.RawMessage
		Error   *struct{ Data struct{ Reason string } }
		Result  *struct {
			ProtocolVersion string
			Capabilities    connectObject
			ServerInfo      struct{ Name, Version string }
		}
	}
	if json.Unmarshal(line, &response) != nil || response.JSONRPC != "2.0" || string(response.ID) != "1" {
		return false, "", false
	}
	if response.Error != nil && response.Result == nil {
		return false, response.Error.Data.Reason, true
	}
	r := response.Result
	if r != nil && response.Error == nil && r.Capabilities != nil && r.ServerInfo.Name != "" && r.ServerInfo.Version != "" {
		switch r.ProtocolVersion {
		case "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05":
			return true, "", true
		}
	}
	return false, "", true
}

// Only a public-looking diagnostic code may be shown, not arbitrary child text.
var connectReasonCode = regexp.MustCompile(`^[a-z][a-z_]{0,47}$`)

func connectProbeError(reason string) error {
	switch reason {
	case "not_paired":
		return errors.New("this Beacon is not paired; get a pairing code from Signal and run `beacon setup --pair`, then retry")
	case "identity_mismatch":
		return errors.New("the Beacon assistant does not match the paired Signal account; verify you're signed into the original account and run `beacon setup --pair` with a fresh code")
	case "signal_unauthorized":
		return errors.New("the Signal service did not authorize Beacon's assistant; get a fresh code for the paired account, run `beacon setup --pair`, and retry")
	case "signal_unreachable":
		return errors.New("the Beacon assistant could not reach Signal; check that you can open Signal on this network, then retry")
	case "conflict":
		return errors.New("the local Beacon pairing is incomplete or inconsistent; close vault editors and run `beacon setup --pair` with a fresh code for the same account. If it still fails, ask your Beacon administrator for help")
	case "signal_response_error":
		//lint:ignore ST1005 Signal is a proper name.
		return errors.New("Signal did not accept the request; try again, and if it repeats, pair again or ask your Signal administrator")
	case "invalid_request":
		return errors.New("the Beacon MCP check sent a request that was rejected; try again, and if it repeats, ask your Beacon administrator")
	default:
		if connectReasonCode.MatchString(reason) && !connectLooksSecret(reason) {
			return fmt.Errorf("the installed `beacon mcp` did not initialize (reason: %s); retry or ask your Beacon administrator", reason)
		}
		return errors.New("the installed `beacon mcp` did not initialize; retry or ask your Beacon administrator")
	}
}
