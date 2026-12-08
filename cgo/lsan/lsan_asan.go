//go:build asan

// Package lsan lets a Go program that links C code run LeakSanitizer's check before it
// exits. Call Check at the end of a TestMain or main, with the program built by
// `go build -asan` / `go test -asan` and ASAN_OPTIONS=detect_leaks=1.
package lsan

/*
void __lsan_do_leak_check(void);
*/
import "C"

// Check runs LeakSanitizer's check now. A Go program leaves through the
// exit_group system call, which skips libc's atexit handlers, so the usual
// end-of-process leak check never runs and a leaking C library looks clean.
// The symbol comes from the ASan runtime that `go build -asan` links in. With
// ASAN_OPTIONS=detect_leaks=0 the call does nothing.
func Check() { C.__lsan_do_leak_check() }
