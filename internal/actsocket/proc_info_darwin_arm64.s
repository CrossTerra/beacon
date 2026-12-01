#include "textflag.h"

// proc_info_extended_id(PROC_INFO_CALL_PIDINFO, pid, flavor, PIF_COMPARE_IDVERSION,
//                     version, 0, buf, size). ABI: Darwin ARM64 BSD syscall.
TEXT ·extendedProcInfo(SB), NOSPLIT, $0-48
	MOVD $545, R16
	MOVD $2, R0
	MOVD pid+0(FP), R1
	MOVD flavor+8(FP), R2
	MOVD $1, R3
	MOVD version+16(FP), R4
	MOVD ZR, R5
	MOVD buf+24(FP), R6
	MOVD size+32(FP), R7
	SVC $0x80
	BCC ok
	MOVD $-1, R0
ok:
	MOVD R0, n+40(FP)
	RET
