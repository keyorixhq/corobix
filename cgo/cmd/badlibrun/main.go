// Command badlibrun runs one planted-bug case from internal/badlib and prints
// the death end marker when the case returns. Used by the self-tests, built
// with and without sanitizers.
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/keyorixhq/corobix/cgo/death"
	"github.com/keyorixhq/corobix/cgo/internal/badlib"
	"github.com/keyorixhq/corobix/cgo/lsan"
)

var cases = map[string]func(){
	"clean":            func() { _ = badlib.HeapOverflowOK("x", 16); _ = badlib.UAFOK(); _ = badlib.LeakOK() },
	"heap-overflow":    func() { _ = badlib.HeapOverflowBad("x", 16) },
	"heap-overflow-ok": func() { _ = badlib.HeapOverflowOK("x", 16) },
	"uaf":              func() { _ = badlib.UAFBad() },
	"uaf-ok":           func() { _ = badlib.UAFOK() },
	"leak": func() {
		for i := 0; i < 10; i++ {
			_ = badlib.LeakBad()
		}
	},
	"leak-ok": func() {
		for i := 0; i < 10; i++ {
			_ = badlib.LeakOK()
		}
	},
	"abort":    func() { _ = badlib.ParseAbortBad("!x") },
	"abort-ok": func() { _ = badlib.ParseAbortOK("!x") },
	"exit3":    func() { badlib.ExitBad(3) },
	"exit0":    func() { badlib.ExitBad(0) },
	"segv":     func() { _ = badlib.SegvBad() },
	"go-panic": func() { var m map[string]int; m["a"] = 1 },
	"ubsan":    func() { _ = badlib.UBBad(2147483647) },
	"ubsan-ok": func() { _ = badlib.UBOK(2147483647) },
	"hang":     func() { time.Sleep(time.Hour) },
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: badlibrun CASE")
		os.Exit(2)
	}
	fn, ok := cases[os.Args[1]]
	if !ok {
		fmt.Fprintln(os.Stderr, "unknown case")
		os.Exit(2)
	}
	fn()
	lsan.Check() // Go exits without libc atexit handlers; run the leak check by hand
	fmt.Print(death.EndMarker)
}
