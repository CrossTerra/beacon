package actsocket

import (
	"golang.org/x/sys/unix"
	"unsafe"
)

func extendedProcInfo(pid, flavor, version uintptr, buf unsafe.Pointer, size uintptr) int {
	//lint:ignore SA1019 x/sys does not wrap Darwin's extended proc_info syscall.
	n, _, err := unix.Syscall9(545, 2, pid, flavor, 1, version, 0, uintptr(buf), size, 0)
	if err != 0 {
		return -1
	}
	return int(n)
}
