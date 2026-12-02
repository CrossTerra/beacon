package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLogsServiceFile(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o700))
	var out, stderr bytes.Buffer
	a := &app{stdout: &out, stderr: &stderr}
	run := func() error {
		out.Reset()
		if runtime.GOOS == "darwin" {
			return a.cmdLogs(t.Context(), []string{"--service", "--state-dir", dir})
		}
		return a.readLogs(t.Context(), "darwin", dir, true)
	}
	path := filepath.Join(dir, "serve.log")
	must(t, os.WriteFile(filepath.Join(dir, "collector.log"), []byte("not the service log"), 0o600))
	must(t, run())
	if out.String() != "no service log yet\n" {
		t.Fatal(out.String())
	}
	must(t, os.WriteFile(path, append([]byte("old"), bytes.Repeat([]byte("x"), logReadLimit)...), 0o600))
	must(t, run())
	if out.Len() != logReadLimit || out.Bytes()[0] != 'x' {
		t.Fatalf("unexpected service log tail (%d bytes)", out.Len())
	}
	for _, name := range []string{"wide permissions", "symlink", "FIFO", "hard link"} {
		t.Run(name, func(t *testing.T) {
			must(t, os.Remove(path))
			other := filepath.Join(dir, "collector.log")
			switch name {
			case "wide permissions":
				must(t, os.WriteFile(path, []byte("not private"), 0o644))
				must(t, os.Chmod(path, 0o644)) // make the refusal independent of caller umask
			case "symlink":
				must(t, os.Symlink(other, path))
			case "FIFO":
				must(t, unix.Mkfifo(path, 0o600))
			case "hard link":
				must(t, os.Link(other, path))
			}
			if err := run(); err == nil || out.Len() != 0 {
				t.Fatalf("accepted %s: %v", name, err)
			}
		})
	}
}

func TestLogsServiceJournal(t *testing.T) {
	var out bytes.Buffer
	a := &app{stdout: &out, serviceJournal: func(_ context.Context, w io.Writer) error {
		_, err := io.WriteString(w, "service line\n")
		return err
	}}
	must(t, a.readLogs(t.Context(), "linux", "", true))
	if out.String() != "service line\n" {
		t.Fatal(out.String())
	}
	if err := a.readLogs(t.Context(), "linux", t.TempDir(), true); err == nil || out.String() != "service line\n" {
		t.Fatal("Linux used the installed journal for a custom state directory")
	}
	cmd := serviceJournalCommand(t.Context())
	want := []string{"/usr/bin/journalctl", "--user", "--user-unit=beacon.service", "--no-pager", "--quiet", "--lines=200", "--output=cat"}
	if !reflect.DeepEqual(cmd.Args, want) || !reflect.DeepEqual(cmd.Env, []string{"LC_ALL=C"}) {
		t.Fatalf("unexpected journal invocation: %q %q", cmd.Args, cmd.Env)
	}
	p := filepath.Join(t.TempDir(), "journal-fixture")
	must(t, os.WriteFile(p, bytes.Repeat([]byte("x"), logReadLimit+1), 0o600))
	out.Reset()
	must(t, copyServiceJournal(t.Context(), &out, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "/bin/cat", p)
	}))
	if out.Len() != logReadLimit {
		t.Fatalf("wanted bounded journal, got %d bytes", out.Len())
	}
	out.Reset()
	err := copyServiceJournal(t.Context(), &out, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "/bin/sh", "-c", "echo PRIVATE >&2; exit 1")
	})
	if err == nil || strings.Contains(err.Error(), "PRIVATE") || out.Len() != 0 {
		t.Fatalf("leaked journal error: %v %q", err, out.String())
	}
}
