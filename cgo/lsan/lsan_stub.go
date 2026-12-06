//go:build !asan

package lsan

// Check is a no-op without `go build -asan`: there is no LeakSanitizer
// runtime to call (see lsan_asan.go).
func Check() {}
