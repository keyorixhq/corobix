// Package badlib is a tiny C library with planted bugs, one class each, and a
// fixed twin per bug. It exists so every cgo oracle can be shown to catch
// its planted bug and to stay quiet on the twin. Not for production use.
package badlib

/*
#include <stdlib.h>
#include "badlib.h"
*/
import "C"

import (
	"errors"
	"math"
	"strings"
	"unsafe"
)

func HeapOverflowBad(s string, n int) int { return heapOverflow(s, n, true) }
func HeapOverflowOK(s string, n int) int  { return heapOverflow(s, n, false) }
func heapOverflow(s string, n int, bad bool) int {
	cs := C.CString(s)
	defer C.free(unsafe.Pointer(cs))
	if bad {
		return int(C.bl_heap_overflow_bad(cs, C.size_t(n)))
	}
	return int(C.bl_heap_overflow_ok(cs, C.size_t(n)))
}

func UAFBad() int { return int(C.bl_uaf_bad()) }
func UAFOK() int  { return int(C.bl_uaf_ok()) }

func LeakBad() int { return int(C.bl_leak_bad()) }
func LeakOK() int  { return int(C.bl_leak_ok()) }

// ReportLenBad passes len(b) through a C.int and truncates above 2^31-1.
func ReportLenBad(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	return int64(C.bl_len32(unsafe.Pointer(&b[0]), C.int(len(b))))
}

// ReportLen16Bad passes len(b) through an unsigned short.
func ReportLen16Bad(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	return int64(C.bl_len16(unsafe.Pointer(&b[0]), C.ushort(len(b))))
}

var ErrTooLong = errors.New("badlib: input too long")

// ReportLenOK uses size_t and checks the range.
func ReportLenOK(b []byte) (int64, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if uint64(len(b)) > math.MaxInt64 {
		return 0, ErrTooLong
	}
	return int64(C.bl_len64(unsafe.Pointer(&b[0]), C.size_t(len(b)))), nil
}

// PathSafeBad validates the C string made by C.CString: anything after an
// embedded NUL is invisible to the check.
func PathSafeBad(s string) bool {
	cs := C.CString(s)
	defer C.free(unsafe.Pointer(cs))
	return C.bl_path_safe(cs) != 0
}

// PathSafeOK rejects embedded NULs first.
func PathSafeOK(s string) bool {
	if strings.IndexByte(s, 0) >= 0 {
		return false
	}
	return PathSafeBad(s)
}

// PathSafeModel is the intended semantics: safe iff no NUL and no "..".
func PathSafeModel(s string) bool {
	return !strings.Contains(s, "\x00") && !strings.Contains(s, "..")
}

// FmtIDBad returns the contents of a shared static C buffer.
func FmtIDBad(id int) string { return C.GoString(C.bl_fmt_id_bad(C.int(id))) }

func FmtIDOK(id int) string {
	var buf [64]C.char
	C.bl_fmt_id_ok(C.int(id), &buf[0], C.size_t(len(buf)))
	return C.GoString(&buf[0])
}

func ParseAbortBad(s string) int {
	cs := C.CString(s)
	defer C.free(unsafe.Pointer(cs))
	return int(C.bl_parse_abort_bad(cs))
}
func ParseAbortOK(s string) int {
	cs := C.CString(s)
	defer C.free(unsafe.Pointer(cs))
	return int(C.bl_parse_abort_ok(cs))
}
func ExitBad(code int) { C.bl_exit_bad(C.int(code)) }
func SegvBad() int     { return int(C.bl_segv_bad()) }

func InstallBadHandler()     { C.bl_install_bad_handler() }
func InstallOnstackHandler() { C.bl_install_onstack_handler() }

func BlockMS(ms int) { C.bl_block_ms(C.int(ms)) }

func LiveResources() int { return int(C.bl_live_resources()) }
func ResetResources()    { C.bl_reset_resources() }

func UBBad(x int) int { return int(C.bl_ub_bad(C.int(x))) }
func UBOK(x int) int  { return int(C.bl_ub_ok(C.int(x))) }
