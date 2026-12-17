package actionexec

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

// loginShellWait bounds how long the person's profile may take to load (DEC-125).
var loginShellWait = 20 * time.Second

const loginShellOutputMax = 1 << 20

// ErrLoginShell means the login shell did not give Beacon an environment: it failed, timed out or printed
// too much. Its message never includes what the profile printed.
var ErrLoginShell = approval.Refusal{Code: "login_shell_failed"}

// LoginShellEnv returns the environment an interactive login shell ends with, as when the person opens a
// terminal and runs an agent there (DEC-125). The shell starts in the home directory with only the account's
// identity and a system PATH, reads the person's profile, then prints its environment after a random marker,
// so anything the profile prints is ignored. OpenCode's and Beacon's own variables and loader variables are
// dropped, so a profile cannot replace the gate's configuration; HOME, USER and LOGNAME stay the account's.
func LoginShellEnv(ctx context.Context, shell, home, user string) ([]string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	marker := "__BEACON_ENV_" + hex.EncodeToString(nonce) + "__"
	ctx, cancel := context.WithTimeout(ctx, loginShellWait)
	defer cancel()
	// The marker is its own line, printed without a NUL: some shells' printf stops at one.
	cmd := exec.CommandContext(ctx, shell, "-i", "-l", "-c", `printf '\n%s\n' `+marker+`; exec /usr/bin/env -0`)
	cmd.Env = []string{"HOME=" + home, "USER=" + user, "LOGNAME=" + user, "SHELL=" + shell,
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "TERM=xterm-256color"}
	cmd.Dir = home
	var out limitedBuffer
	cmd.Stdout, cmd.Stderr = &out, io.Discard
	// Its own process group, so a timeout also ends anything the profile started.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	_, printed, found := bytes.Cut(out.Bytes(), []byte("\n"+marker+"\n"))
	var exited *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return nil, loginShellError("timed out")
	case out.over:
		return nil, loginShellError("printed too much")
	case err != nil && !errors.As(err, &exited):
		return nil, loginShellError(fmt.Sprintf("could not run: %v", err))
	case !found:
		return nil, loginShellError(fmt.Sprintf("printed no environment (exit status %d)", cmd.ProcessState.ExitCode()))
	}
	return shellEnvironment(printed, home, user), nil
}

// loginShellError says why, in fixed words: never anything the profile printed.
func loginShellError(why string) error {
	return fmt.Errorf("%w: the login shell %s", ErrLoginShell, why)
}

// shellEnvironment parses env -0 output and applies Beacon's overrides.
func shellEnvironment(printed []byte, home, user string) []string {
	env := []string{"HOME=" + home, "USER=" + user, "LOGNAME=" + user}
	seen := map[string]bool{"HOME": true, "USER": true, "LOGNAME": true}
	for _, entry := range strings.Split(string(printed), "\x00") {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || key == "" || seen[key] || !inheritedVariable(key) {
			continue
		}
		seen[key] = true
		env = append(env, entry)
	}
	if !seen["PATH"] {
		env = append(env, "PATH=/usr/bin:/bin:/usr/sbin:/sbin")
	}
	return env
}

// inheritedVariable reports whether a login shell's variable passes to agents. The shell's own bookkeeping
// is left out, and so are variables that could change OpenCode's configuration or the gate, or load code
// into OpenCode.
func inheritedVariable(key string) bool {
	switch key {
	case "PWD", "OLDPWD", "SHLVL", "_":
		return false
	}
	for _, prefix := range []string{"OPENCODE_", "BEACON_", "DYLD_", "LD_"} {
		if strings.HasPrefix(key, prefix) {
			return false
		}
	}
	return true
}

// withPath returns env with dirs appended to its PATH where missing.
func withPath(env []string, dirs ...string) []string {
	out := append([]string(nil), env...)
	for i, v := range out {
		path, ok := strings.CutPrefix(v, "PATH=")
		if !ok {
			continue
		}
		have := map[string]bool{}
		for _, d := range strings.Split(path, ":") {
			have[d] = true
		}
		for _, d := range dirs {
			if !have[d] {
				path += ":" + d
				have[d] = true
			}
		}
		out[i] = "PATH=" + path
	}
	return out
}

type limitedBuffer struct {
	bytes.Buffer
	over bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > loginShellOutputMax {
		b.over = true
		return 0, errors.New("login shell output too large")
	}
	return b.Buffer.Write(p)
}
