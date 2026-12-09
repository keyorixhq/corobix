package harness

import "testing"

const panicInTarget = `--- FAIL: FuzzCrbx_IsSafeURL (0.00s)
panic: runtime error: slice bounds out of range [:1] with capacity 0 [recovered, repanicked]

goroutine 14 [running]:
testing.tRunner.func1.2({0x1, 0x2})
	/opt/homebrew/Cellar/go/1.27.4/libexec/src/testing/testing.go:2125 +0x1a0
panic({0x1, 0x2})
	/opt/homebrew/Cellar/go/1.27.4/libexec/src/runtime/panic.go:859 +0x120
github.com/gomarkdown/markdown/parser.IsSafeURL({0x1, 0x0, 0x0})
	/tmp/rb2/B14/parser/parser.go:780 +0x1f0
github.com/gomarkdown/markdown/.crbx-fz/harness/parser.FuzzCrbx_IsSafeURL.func1.1({0x1})
	/tmp/rb2/B14/.crbx-fz/harness/parser/FuzzCrbx_IsSafeURL_test.go:21 +0x28
github.com/gomarkdown/markdown/.crbx-fz/harness/parser.crbxfzCall.func2(0x1)
	/tmp/rb2/B14/.crbx-fz/harness/parser/crbxfz_guard_test.go:116 +0x60
`

const panicInHarness = `panic: runtime error: invalid memory address or nil pointer dereference

goroutine 7 [running]:
panic({0x1, 0x2})
	/usr/local/go/src/runtime/panic.go:859 +0x120
x/.crbx-fz/harness/parser.FuzzCrbx_Walk.func1.1({0x1})
	/tmp/m/.crbx-fz/harness/parser/FuzzCrbx_Walk_test.go:27 +0x28
`

func TestSeedCause(t *testing.T) {
	for _, c := range []struct {
		name, out, cause, where string
	}{
		{"panic in the target", panicInTarget, CauseTarget, "parser.go:780"},
		{"panic in generated code", panicInHarness, CauseHarness, "FuzzCrbx_Walk_test.go:27"},
		{"timeout", "panic: crbx-fz: timeout: html.Escape was still running after 5s\n", CauseTimeout, ""},
		{"deadlock", "fatal error: all goroutines are asleep - deadlock!\n", CauseTimeout, ""},
		{"no trace", "FAIL\n", CauseUnknown, ""},
	} {
		cause, where := SeedCause(c.out)
		if cause != c.cause || where != c.where {
			t.Errorf("%s: got (%s, %q), want (%s, %q)", c.name, cause, where, c.cause, c.where)
		}
	}
}
