package vault

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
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
