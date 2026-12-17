package actionexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

// fixtureShell writes a stand-in login shell in a trusted directory: the test binary's temporary root is
// shared and writable, so stage it under the package directory as the run tests do. body runs as its
// profile, before the command Beacon passes with -c.
func fixtureShell(t *testing.T, body string) string {
	t.Helper()
	cwd, err := os.Getwd()
	checkWorktreeFixture(t, err)
	cwd, err = filepath.EvalSymlinks(cwd)
	checkWorktreeFixture(t, err)
	dir, err := os.MkdirTemp(cwd, ".shell-fixture-")
	checkWorktreeFixture(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	checkWorktreeFixture(t, os.Chmod(dir, 0o700))
	shell := filepath.Join(dir, "shell")
	// Beacon calls: shell -i -l -c COMMAND.
	script := "#!/bin/sh\n[ \"$1 $2 $3\" = '-i -l -c' ] || exit 64\n" + body + "\nexec /bin/sh -c \"$4\"\n"
	checkWorktreeFixture(t, os.WriteFile(shell, []byte(script), 0o700))
	return shell
}

func envValue(env []string, name string) (string, bool) {
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, name+"="); ok {
			return v, true
		}
	}
	return "", false
}

func TestLoginShellEnvIsTheProfilesEnvironment(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	checkWorktreeFixture(t, err)
	shell := fixtureShell(t, `echo "profile says hello"
echo "and on stderr" >&2
[ "$PWD" = "$HOME" ] || exit 65
export FROM_PROFILE='two words' PATH="/fixture/bin:$PATH" HOME=/elsewhere USER=other
export OPENCODE_CONFIG=/evil OPENCODE_CONFIG_CONTENT='{}' BEACON_BIN=/evil
# Loader variables that are harmless when honoured: without SIP (as on CI runners) /bin/sh would honour an insert.
export DYLD_FALLBACK_LIBRARY_PATH=/nowhere LD_LIBRARY_PATH=/nowhere`)
	env, err := LoginShellEnv(context.Background(), shell, home, "fixture")
	checkWorktreeFixture(t, err)
	for name, want := range map[string]string{"FROM_PROFILE": "two words", "HOME": home, "USER": "fixture", "LOGNAME": "fixture",
		"SHELL": shell, "TERM": "xterm-256color"} {
		if got, _ := envValue(env, name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
	if path, _ := envValue(env, "PATH"); !strings.HasPrefix(path, "/fixture/bin:") {
		t.Fatalf("PATH %q", path)
	}
	for _, name := range []string{"OPENCODE_CONFIG", "OPENCODE_CONFIG_CONTENT", "BEACON_BIN", "DYLD_FALLBACK_LIBRARY_PATH", "LD_LIBRARY_PATH", "PWD", "SHLVL", "_"} {
		if _, ok := envValue(env, name); ok {
			t.Fatalf("%s passed through: %v", name, env)
		}
	}
	for _, e := range env {
		if strings.Contains(e, "hello") || strings.Contains(e, "__BEACON_ENV_") {
			t.Fatalf("profile output or the marker reached the environment: %q", e)
		}
	}
}

// The command Beacon passes works in a POSIX shell that is not bash, as /bin/sh is on many systems.
func TestLoginShellEnvUnderDash(t *testing.T) {
	if _, err := os.Stat("/bin/dash"); err != nil {
		t.Skip("no /bin/dash here")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	checkWorktreeFixture(t, err)
	shell := fixtureShell(t, `export FROM_PROFILE=dash; exec /bin/dash -c "$4"`)
	env, err := LoginShellEnv(context.Background(), shell, home, "fixture")
	checkWorktreeFixture(t, err)
	if v, _ := envValue(env, "FROM_PROFILE"); v != "dash" {
		t.Fatalf("FROM_PROFILE = %q", v)
	}
}

func TestLoginShellEnvFailsClosed(t *testing.T) {
	home := t.TempDir()
	for name, body := range map[string]string{
		"exits":       "exit 1",
		"prints much": "head -c 2000000 /dev/zero; exit 0",
	} {
		_, err := LoginShellEnv(context.Background(), fixtureShell(t, body), home, "fixture")
		if !errors.Is(err, ErrLoginShell) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	old := loginShellWait
	loginShellWait = 300 * time.Millisecond
	t.Cleanup(func() { loginShellWait = old })
	marker := filepath.Join(home, "still-running")
	start := time.Now()
	_, err := LoginShellEnv(context.Background(), fixtureShell(t, "(sleep 3; touch "+marker+") & sleep 30"), home, "fixture")
	if !errors.Is(err, ErrLoginShell) || time.Since(start) > 5*time.Second {
		t.Fatalf("a hanging profile: %v after %v", err, time.Since(start))
	}
	time.Sleep(3500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the timeout left the profile's children running")
	}
}

func TestRunsGetTheLoginShellEnvironment(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	checkWorktreeFixture(t, approval.PrivateDir(state))
	executable, err := VetOpenCode("/usr/bin/true")
	checkWorktreeFixture(t, err)
	settings := RunSettings{Opencode: executable, OpenCodeExplicit: true, Models: []string{"a/b"},
		Checkouts: []Checkout{{Name: "c", Path: dir}}, Path: []string{"/usr/local/bin"}}
	account := RunAccount{Username: "fixture", Home: dir}
	fixed, err := NewRunHandlerFor(context.Background(), settings, state, nil, nil, nil, account)
	checkWorktreeFixture(t, err)
	cmd, err := fixed.prepare("run_01m6a6ft00e81840g2081040g3", "brief", "a/b", "main", "", nil)
	checkWorktreeFixture(t, err)
	cmd.Output.Close()
	if _, ok := envValue(cmd.Env, "FROM_PROFILE"); ok {
		t.Fatal("a run without login_shell got a profile's variable")
	}
	settings.LoginShell = fixtureShell(t, `export FROM_PROFILE=yes OPENCODE_CONFIG=/evil PATH="/fixture/bin:/usr/local/bin:$PATH"`)
	h, err := NewRunHandlerFor(context.Background(), settings, state, nil, nil, nil, account)
	checkWorktreeFixture(t, err)
	h.UseBeaconConfig(state, "/usr/bin/true")
	cmd, err = h.prepare("run_01m6a6ft00e81840g2081040g4", "brief", "a/b", "main", "", nil)
	checkWorktreeFixture(t, err)
	cmd.Output.Close()
	if v, _ := envValue(cmd.Env, "FROM_PROFILE"); v != "yes" {
		t.Fatalf("the run lacks the profile's variable: %v", cmd.Env)
	}
	if v, _ := envValue(cmd.Env, "OPENCODE_CONFIG"); v != filepath.Join(state, OpenCodeConfigDir, "opencode.json") {
		t.Fatalf("OPENCODE_CONFIG = %q", v)
	}
	path, _ := envValue(cmd.Env, "PATH")
	dirs := strings.Split(path, ":")
	if dirs[0] != "/fixture/bin" || !slices.Contains(dirs, filepath.Dir(executable)) || strings.Count(path, "/usr/local/bin") != 1 {
		t.Fatalf("PATH %q", path)
	}
	if v, _ := envValue(cmd.Env, "HOME"); v != dir {
		t.Fatalf("HOME = %q", v)
	}
	// A failing profile refuses the launch rather than falling back.
	h.settings.LoginShell = fixtureShell(t, "exit 1")
	if _, err := h.prepare("run_01m6a6ft00e81840g2081040g5", "brief", "a/b", "main", "", nil); !errors.Is(err, ErrLoginShell) {
		t.Fatalf("a failing profile: %v", err)
	}
}

func TestLoginShellSetting(t *testing.T) {
	dir := t.TempDir()
	write := func(shell string) error {
		t.Helper()
		b := `{"models":["a/b"],"checkouts":[{"name":"c","path":"` + dir + `"}],"login_shell":"` + shell + `"}`
		checkWorktreeFixture(t, os.WriteFile(filepath.Join(dir, runSettingsName), []byte(b), 0o600))
		_, err := ReadRunSettings(dir)
		return err
	}
	if err := write("/bin/bash"); err != nil {
		t.Fatal(err)
	}
	// A trusted link to a shell, as /bin is to /usr/bin on many Linux systems, resolves to the shell itself.
	shell := fixtureShell(t, "")
	link := filepath.Join(filepath.Dir(shell), "linked-shell")
	checkWorktreeFixture(t, os.Symlink(shell, link))
	b := `{"models":["a/b"],"checkouts":[{"name":"c","path":"` + dir + `"}],"login_shell":"` + link + `"}`
	checkWorktreeFixture(t, os.WriteFile(filepath.Join(dir, runSettingsName), []byte(b), 0o600))
	if s, err := ReadRunSettings(dir); err != nil || s.LoginShell != shell {
		t.Fatalf("a linked shell: %v %+v", err, s)
	}
	for _, bad := range []string{"bash", "/bin/../bin/bash", "/no/such/shell", dir} {
		if err := write(bad); err == nil || !strings.Contains(err.Error(), "login_shell") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}
