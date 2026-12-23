package vault

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/statefile"
)

func TestSessionBusSocket(t *testing.T) {
	for _, tc := range []struct{ addr, dir, want string }{
		{"", "/run/user/123", "/run/user/123/bus"},
		{"unix:path=/fixture/bus", "", "/fixture/bus"},
		{"unix:path=%2ffixture%2cbus%3b", "", "/fixture,bus;"},
		{"unix:abstract=fixture%2dbus,guid=0123456789abcdef0123456789abcdef", "", "@fixture-bus"},
		{"", "relative", ""},
		{"autolaunch:", "/run/user/123", ""},
		{"tcp:host=127.0.0.1,port=1", "/run/user/123", ""},
		{"nonce-tcp:host=127.0.0.1,port=1,noncefile=/fixture/nonce", "", ""},
		{"unix:path=/fixture/bus;tcp:host=127.0.0.1,port=1", "", ""},
		{"tcp:host=127.0.0.1,port=1;unix:path=/fixture/bus", "", ""},
		{"unix:path=/fixture/bus;unix:abstract=other", "", ""},
		{"unix:path=/fixture/bus,abstract=other", "", ""},
		{"unix:path=/fixture/bus,path=/other", "", ""},
		{"unix:path=/fixture%00bus", "", ""},
		{"unix:path=/fixture%2bus%", "", ""},
		{"unix:path=relative", "", ""},
		{"unix:abstract=", "", ""},
		{"unix:runtime=yes", "", ""},
	} {
		got, err := sessionBusSocket(tc.addr, tc.dir)
		if got != tc.want || tc.want == "" && !errors.Is(err, ErrKeyMissing) || tc.want != "" && err != nil {
			t.Errorf("address %q, runtime %q: got %q (%v), want %q", tc.addr, tc.dir, got, err, tc.want)
		}
	}
}

func TestSecretServiceNeverDialsNetworkBus(t *testing.T) {
	for _, mode := range []string{"load", "save"} {
		t.Run(mode, func(t *testing.T) {
			// A disposable loopback listener only detects a dial. It is not a bus and reads no data.
			l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
			done := make(chan error, 1)
			go func() {
				c, err := l.AcceptTCP()
				if err == nil {
					c.Close() // don't leave even a regressed client blocked in auth
				}
				done <- err
			}()

			dir := t.TempDir()
			t.Setenv("XDG_RUNTIME_DIR", dir)
			addr := fmt.Sprintf("tcp:host=127.0.0.1,port=%d", l.Addr().(*net.TCPAddr).Port)
			const id = "0123456789abcdef0123456789abcdef"
			if mode == "load" {
				t.Setenv("DBUS_SESSION_BUS_ADDRESS", addr)
				if key, err := loadSessionKey(id); key != nil || !errors.Is(err, ErrKeyMissing) {
					t.Fatal("a non-local bus was usable to load a vault key")
				}
			} else {
				t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(dir, "absent")+";"+addr)
				if stored, err := saveKeyToSession(t.Context(), id, []byte("synthetic vault key")); stored || err != nil {
					t.Fatal("a non-local fallback bus was usable to store a vault key")
				}
			}
			if err := l.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("vault connected to a network bus")
			}
		})
	}
}

func TestSetupSessionBus(t *testing.T) {
	checkStopped := func(t *testing.T, dir string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Errorf("Setup returned %v, want %v", err, want)
		}
		for _, name := range []string{keyName, keyRef, dbName} {
			if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s must be absent after interrupted setup: %v", name, err)
			}
		}
	}
	t.Run("cancel during probe", func(t *testing.T) {
		l := silentSessionBus(t)
		if err := l.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "state")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- Setup(ctx, dir) }()
		c, err := l.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		cancel() // The probe connected; do not reply or close the socket until Setup returns.
		select {
		case err := <-result:
			checkStopped(t, dir, err, context.Canceled)
		case <-time.After(10 * time.Second):
			t.Fatal("Setup did not return after cancellation")
		}
	})
	t.Run("expired caller deadline", func(t *testing.T) {
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
		t.Setenv("XDG_RUNTIME_DIR", t.TempDir()) // No bus, which would otherwise permit fallback.
		dir := filepath.Join(t.TempDir(), "state")
		ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()
		checkStopped(t, dir, Setup(ctx, dir), context.DeadlineExceeded)
	})
	t.Run("active caller with unavailable bus", func(t *testing.T) {
		silentSessionBus(t) // Let the probe's own timeout expire, not the caller's.
		dir := filepath.Join(t.TempDir(), "state")
		if err := Setup(t.Context(), dir); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{keyName, dbName} {
			if _, err := statefile.CheckPrivate(filepath.Join(dir, name), 0o600); err != nil {
				t.Fatalf("missing or non-private %s: %v", name, err)
			}
		}
		if _, err := os.Lstat(filepath.Join(dir, keyRef)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("fallback must not publish a Secret Service reference: %v", err)
		}
		if err := Setup(t.Context(), dir); !errors.Is(err, ErrExists) {
			t.Fatalf("fallback vault does not reopen: %v", err)
		}
	})
}

func silentSessionBus(t *testing.T) *net.UnixListener {
	t.Helper()
	// Linux assigns a unique abstract address, so no filesystem socket path is needed.
	l, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:abstract="+strings.TrimPrefix(l.Addr().String(), "@"))
	t.Setenv("XDG_RUNTIME_DIR", "")
	return l
}
