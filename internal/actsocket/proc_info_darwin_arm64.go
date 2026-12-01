package actsocket

import "unsafe"

// Go 1.24's Darwin arm64 Syscall9 does not load R7. This leaf wrapper passes the eighth
// argument (buffer size) explicitly. No Go pointers are retained by the kernel.
//
//go:noescape
func extendedProcInfo(pid, flavor, version uintptr, buf unsafe.Pointer, size uintptr) (n int)
