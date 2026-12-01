package actsocket

import (
	"encoding/binary"
	"net"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func platformSessions() sessionReader {
	return sessionReader{token: socketAudit, self: ownAuditSession, identity: readProcessID, coalitions: readCoalitions, holds: peerHoldsSocket,
		boot: func() string { uuid, _ := unix.Sysctl("kern.bootsessionuuid"); return uuid },
		bootTime: func() time.Time {
			v, err := unix.SysctlTimeval("kern.boottime")
			if err != nil || v.Sec <= 0 || v.Usec < 0 || v.Usec >= 1_000_000 {
				return time.Time{}
			}
			return time.Unix(v.Sec, int64(v.Usec)*1000)
		},
		uptime: func() (time.Duration, bool) {
			var v unix.Timespec
			if unix.ClockGettime(unix.CLOCK_UPTIME_RAW, &v) != nil || v.Nano() <= 0 {
				return 0, false
			}
			return time.Duration(v.Nano()), true
		},
	}
}

func socketAudit(c *net.UnixConn) auditPeer {
	raw, err := c.SyscallConn()
	if err != nil {
		return auditPeer{}
	}
	var peer auditPeer
	if err := raw.Control(func(fd uintptr) {
		var token [8]uint32
		n := uint32(unsafe.Sizeof(token))
		//lint:ignore SA1019 x/sys has no LOCAL_PEERTOKEN wrapper.
		_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_LOCAL, unix.LOCAL_PEERTOKEN,
			uintptr(unsafe.Pointer(&token)), uintptr(unsafe.Pointer(&n)), 0)
		if errno == 0 && n == uint32(unsafe.Sizeof(token)) {
			// XNU task_fill_audit_token and bsm audit_token_to_*.
			peer = auditPeer{int(int32(token[5])), token[1], token[6], token[7]}
		}
	}); err != nil {
		return auditPeer{}
	}
	return peer
}

func ownAuditSession() uint32 {
	var info [12]uint32 // auditinfo_addr_t: ai_asid at byte 36
	//lint:ignore SA1019 x/sys has no getaudit_addr wrapper.
	_, _, errno := unix.Syscall(unix.SYS_GETAUDIT_ADDR, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), 0)
	if errno != 0 {
		return 0
	}
	return info[9]
}

func readProcessID(pid int) processID {
	var buf [56]byte // PROC_PIDUNIQIDENTIFIERINFO, p_idversion at byte 32
	if processInfo(2, pid, 17, 0, buf[:]) != len(buf) {
		return processID{}
	}
	return processID{binary.NativeEndian.Uint64(buf[16:24]), binary.NativeEndian.Uint32(buf[32:36])}
}

func readCoalitions(pid int, version uint32) coalitions {
	var buf [40]byte // PROC_PIDCOALITIONINFO: two IDs, then reserved words
	n := boundProcessInfo(pid, 20, version, buf[:])
	return decodeCoalitions(buf, n)
}

func decodeCoalitions(buf [40]byte, n int) coalitions {
	if n != len(buf) {
		return coalitions{}
	}
	pair := coalitions{binary.NativeEndian.Uint64(buf[:8]), binary.NativeEndian.Uint64(buf[8:16])}
	if !pair.valid() {
		return coalitions{}
	}
	return pair
}

func processInfo(call, pid, flavor, arg int, buf []byte) int {
	//lint:ignore SA1019 x/sys has no proc_pidinfo/proc_pidfdinfo wrappers.
	n, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, uintptr(call), uintptr(pid), uintptr(flavor), uintptr(arg), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	runtime.KeepAlive(buf)
	if errno != 0 {
		return -1
	}
	return int(n)
}

type socketIDs struct{ own, other uint64 }

const maxPeerFDs = 4096

// Ask for one extra record to distinguish an exactly full list from a truncated list.
func validPeerFDList(n int) bool { return n > 0 && n <= maxPeerFDs*8 && n%8 == 0 }

func connectedIDs(pid, fd int) socketIDs {
	// Public sys/proc_info.h socket_fdinfo on Darwin's 64-bit ABIs. An unexpected size is not evidence.
	var buf [792]byte
	if processInfo(3, pid, 3, fd, buf[:]) != len(buf) {
		return socketIDs{}
	}
	u32 := func(off int) uint32 { return binary.NativeEndian.Uint32(buf[off : off+4]) }
	if u32(184) != unix.AF_UNIX || u32(176) != unix.SOCK_STREAM || u32(256) != 3 {
		return socketIDs{}
	}
	const cannotReceive = 0x20 // SS_CANTRCVMORE, including EOF or peer write shutdown
	if binary.NativeEndian.Uint16(buf[192:194])&cannotReceive != 0 {
		return socketIDs{}
	}
	return socketIDs{binary.NativeEndian.Uint64(buf[160:168]), binary.NativeEndian.Uint64(buf[264:272])}
}

// The token only nominates a PID. Compare both opaque socket IDs (XNU fill_socketinfo)
// and do not authorize on a PID lookup alone. inspect brackets this read by pid version.
func peerHoldsSocket(c *net.UnixConn, peer auditPeer) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var found bool
	err = raw.Control(func(fd uintptr) {
		self := os.Getpid()
		accepted := connectedIDs(self, int(fd))
		if accepted.own == 0 || accepted.other == 0 || accepted.own == accepted.other {
			return
		}
		b := make([]byte, (maxPeerFDs+1)*8)
		n := boundProcessInfo(peer.pid, 1, peer.version, b)
		if !validPeerFDList(n) {
			return
		}
		for i := 0; i < n; i += 8 {
			if binary.NativeEndian.Uint32(b[i+4:i+8]) != 2 {
				continue
			} // PROX_FDTYPE_SOCKET
			// proc_pidfdinfo has no ID-version flag; the caller brackets this with process identity reads.
			client := connectedIDs(peer.pid, int(int32(binary.NativeEndian.Uint32(b[i:i+4]))))
			if client.own == accepted.other && client.other == accepted.own {
				found = connectedIDs(self, int(fd)) == accepted
				return
			}
		}
	})
	return err == nil && found
}

func boundProcessInfo(pid, flavor int, version uint32, buf []byte) int {
	if version == 0 {
		return processInfo(2, pid, flavor, 0, buf)
	} // self and the startup child only
	// XNU syscalls.master: proc_info_extended_id; proc_info_private.h: PIF_COMPARE_IDVERSION.
	n := extendedProcInfo(uintptr(pid), uintptr(flavor), uintptr(version), unsafe.Pointer(&buf[0]), uintptr(len(buf)))
	runtime.KeepAlive(buf)
	return n
}
