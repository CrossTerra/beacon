package actsocket

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"syscall"
)

func TestWindowPeerHelper(t *testing.T) {
	path := os.Getenv("BEACON_TEST_PEER_SOCKET")
	if path == "" {
		return
	}
	if os.Getenv("BEACON_TEST_PEER_CHILD") == "parent" {
		c := exec.Command(os.Args[0], "-test.run=^TestWindowPeerHelper$")
		c.Env = []string{"BEACON_TEST_PEER_SOCKET=" + path, "BEACON_TEST_PEER_CHILD=detached"}
		c.SysProcAttr = &unixSysDetach
		if err := c.Start(); err != nil {
			os.Exit(2)
		}
		c.Process.Release()
		os.Exit(0)
	}
	if os.Getenv("BEACON_TEST_PEER_CHILD") == "detached" {
		deadline := time.Now().Add(2 * time.Second)
		for os.Getppid() != 1 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if os.Getppid() != 1 {
			os.Exit(3)
		}
	}
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		os.Exit(4)
	}
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.WriteString(c, "x\n"); err != nil {
		os.Exit(5)
	}
	if os.Getenv("BEACON_TEST_PEER_CHILD") == "close" {
		var signal [1]byte
		if _, err := io.ReadFull(c, signal[:]); err != nil {
			os.Exit(6)
		}
		c.Close()
		_, _ = io.Copy(io.Discard, os.Stdin) // remain alive after closing the peer end
		os.Exit(0)
	}
	_, _ = io.Copy(io.Discard, c)
	os.Exit(0)
}

func TestKernelWindowPeerRejectsUnrelatedProcessAndClosedPeer(t *testing.T) {
	path := filepath.Join(testDir(t), "holder.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	check(t, err)
	defer l.Close()
	check(t, l.SetDeadline(time.Now().Add(5*time.Second)))
	client := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWindowPeerHelper$")
	client.Env = []string{"BEACON_TEST_PEER_SOCKET=" + path, "BEACON_TEST_PEER_CHILD=close"}
	keepAlive, err := client.StdinPipe()
	check(t, err)
	check(t, client.Start())
	defer func() { keepAlive.Close(); check(t, client.Wait()) }()
	c, err := l.AcceptUnix()
	check(t, err)
	defer c.Close()
	check(t, c.SetDeadline(time.Now().Add(5*time.Second)))
	var frame [2]byte
	_, err = io.ReadFull(c, frame[:])
	check(t, err)
	peer := socketAudit(c)
	if peer.pid != client.Process.Pid || !peerHoldsSocket(c, peer) {
		t.Fatal("correct live peer not proved")
	}
	otherPath := filepath.Join(filepath.Dir(path), "unrelated.sock")
	otherListener, err := net.ListenUnix("unix", &net.UnixAddr{Name: otherPath, Net: "unix"})
	check(t, err)
	defer otherListener.Close()
	check(t, otherListener.SetDeadline(time.Now().Add(5*time.Second)))
	unrelated := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWindowPeerHelper$")
	unrelated.Env = []string{"BEACON_TEST_PEER_SOCKET=" + otherPath}
	check(t, unrelated.Start())
	defer func() { check(t, unrelated.Wait()) }()
	other, err := otherListener.AcceptUnix()
	check(t, err)
	defer other.Close()
	check(t, other.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = io.ReadFull(other, frame[:])
	check(t, err)
	nominee := socketAudit(other)
	if nominee.pid != unrelated.Process.Pid || !peerHoldsSocket(other, nominee) {
		t.Fatal("unrelated fixture did not hold its own connection")
	}
	if peerHoldsSocket(c, nominee) {
		t.Error("unrelated live process passed the holder proof for another connection")
	}
	_, err = c.Write([]byte{1})
	check(t, err)
	if _, err := c.Read(frame[:]); err != io.EOF {
		t.Fatalf("expected peer closure, got %v", err)
	}
	if readProcessID(peer.pid).version != peer.version || peerHoldsSocket(c, peer) {
		t.Fatal("closed peer passed the holder proof, or fixture process exited")
	}
}

var unixSysDetach = syscall.SysProcAttr{Setsid: true}

func TestKernelWindowPeerHolderAndDetachedCoalition(t *testing.T) {
	for _, mode := range []string{"child", "parent"} {
		t.Run(mode, func(t *testing.T) {
			dir, err := os.MkdirTemp("", "bwpeer-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			path := filepath.Join(dir, "s")
			l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			l.SetDeadline(time.Now().Add(5 * time.Second))
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWindowPeerHelper$")
			cmd.Env = []string{"BEACON_TEST_PEER_SOCKET=" + path, "BEACON_TEST_PEER_CHILD=" + mode}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer cmd.Wait()
			c, err := l.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(time.Second))
			var b [2]byte
			if _, err := io.ReadFull(c, b[:]); err != nil {
				t.Fatal(err)
			}
			peer := socketAudit(c)
			if peer.pid <= 0 || peer.version == 0 || !peerHoldsSocket(c, peer) {
				t.Fatalf("socket owner could not be proved: %+v", peer)
			}
			if peerHoldsSocket(c, auditPeer{pid: os.Getpid(), version: readProcessID(os.Getpid()).version}) {
				t.Fatal("server identified as client holder")
			}
			if peerHoldsSocket(c, auditPeer{pid: peer.pid, version: peer.version + 1}) {
				t.Fatal("wrong version passed the kernel query")
			}
			own := readCoalitions(os.Getpid(), 0)
			if !own.valid() || readCoalitions(peer.pid, peer.version) != own {
				t.Fatalf("coalition did not survive %s: %+v", mode, peer)
			}
			if readCoalitions(peer.pid, peer.version+1).valid() {
				t.Fatal("coalition query accepted the wrong version")
			}
		})
	}
}

func TestWindowPeerDiagnosticFixture(t *testing.T) {
	dir, err := os.MkdirTemp("", "bdiag-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	j, err := approval.OpenJournal(dir, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	origin, err := approval.ParseOrigin(approval.LocalOrigin, "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Listen(dir, j, Options{Origin: origin})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	defer func() { cancel(); <-done }()
	b, err := Call(ctx, dir, approval.Object{"op": "window-peer"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(b) || !bytes.Contains(b, []byte(`"holds_connection":true`)) || !bytes.Contains(b, []byte(`"rule":"run"`)) {
		t.Fatalf("unexpected diagnostic: %s", b)
	}
	fmt.Printf("beacon act window-peer (temporary listener): %s\n", b)
}

func TestWindowKernelAnswersAreBounded(t *testing.T) {
	var buf [40]byte
	binary.NativeEndian.PutUint64(buf[:8], 1)
	if decodeCoalitions(buf, len(buf)).valid() {
		t.Fatal("zero coalition accepted")
	}
	binary.NativeEndian.PutUint64(buf[8:16], 2)
	if decodeCoalitions(buf, 39).valid() || decodeCoalitions(buf, len(buf)) != (coalitions{1, 2}) {
		t.Fatal("invalid coalition size handling")
	}
	if !validPeerFDList(4096*8) || validPeerFDList(4097*8) || validPeerFDList(9) {
		t.Fatal("descriptor cap not enforced")
	}
}
