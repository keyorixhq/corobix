package triage

import "testing"

const sampleOut = `--- FAIL: FuzzCrbx_Header (0.00s)
    --- FAIL: FuzzCrbx_Header/abc (0.00s)
panic: runtime error: slice bounds out of range [:4] with capacity 1 [recovered, repanicked]

goroutine 25 [running]:
testing.tRunner.func1.2({0x1, 0x2})
	/usr/local/go/src/testing/testing.go:1700 +0x1c
example.com/sample.Header(...)
	/work/p.go:36
example.com/sample/.crbx-fz/harness/sample.FuzzCrbx_Header.func1.1({0x1?, 0x2?})
	/work/.crbx-fz/harness/sample/FuzzCrbx_Header_test.go:21 +0x30
`

const cFaultOut = `fatal error: unexpected signal during runtime execution
[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x7f00]

runtime stack:
runtime.throw({0x1, 0x2})

goroutine 17 gp=0xc0001 m=3 mp=0xc0002 [syscall]:
runtime.cgocall(0x4a5f20, 0xc000123)
	/usr/local/go/src/runtime/cgocall.go:167 +0x4b
example.com/sample._Cfunc_parse(...)
`

const goNilWithSignal = `panic: runtime error: invalid memory address or nil pointer dereference
[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x100]

goroutine 1 [running]:
runtime.cgocallbackg(0x1)
`

func TestSanitizerMessage(t *testing.T) {
	out := "noise\n==4242==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1\nREAD of size 1\n"
	want := "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1"
	if got := Message(out); got != want {
		t.Fatalf("Message = %q", got)
	}
	ub := "/src/lib/x.c:57:12: runtime error: signed integer overflow\n"
	if got := Message(ub); got != "/src/lib/x.c:57:12: runtime error: signed integer overflow" {
		t.Fatalf("Message(ubsan) = %q", got)
	}
}

func TestCClassesAreRatedAndDescribed(t *testing.T) {
	for _, c := range []string{ClassCSanitizer, ClassCFault} {
		if Describe(c) == "" {
			t.Errorf("no description for %s", c)
		}
		if r := Rubric(c, "Parse", "fault", nil); r.Label != "POSSIBLE VULNERABILITY" {
			t.Errorf("%s rated %q", c, r.Label)
		}
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]string{
		sampleOut: ClassPanicIndex,
		"panic: runtime error: invalid memory address or nil pointer dereference": ClassPanicNil,
		"panic: boom": ClassPanicOther,
		"    x_test.go:16: crbx-fz: SUPERLINEAR: f: input x4 -> x8": ClassSuperlinear,
		"crbx-fz: bounded-allocation: f allocated 900 MiB":          ClassAlloc,
		"panic: crbx-fz: timeout: f was still running after 1s":     ClassTimeout,
		"runtime: goroutine stack exceeds 1000000000-byte limit":    ClassStack,
		"panic: crbx-fz: ORACLE-MISMATCH: round-trip: x":            ClassMismatch,
		"all good": ClassUnknown,
		"==4242==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x1":         ClassCSanitizer,
		"/src/lib/x.c:57:12: runtime error: signed integer overflow: 2147483647 + 1 cannot be held": ClassCSanitizer,
		"WARNING: ThreadSanitizer: data race (pid=7)":                                               ClassCSanitizer,
		cFaultOut: ClassCFault,
		"panic: crbx-fz: ORACLE-MISMATCH: sibling: p.Sibling(A,B): A returned error=<nil> but B returned error=x": ClassSibling,
		// A Go nil dereference prints SIGSEGV too, but with a panic line: it stays a Go panic.
		goNilWithSignal: ClassPanicNil,
		// Go's own runtime error text is not a UBSan report.
		"panic: runtime error: integer divide by zero": ClassPanicOther,
	}
	for in, want := range cases {
		if got := Classify(in); got != want {
			t.Errorf("Classify(%.40q) = %s, want %s", in, got, want)
		}
	}
}

func TestFramesAndSignature(t *testing.T) {
	own := Own(Frames(sampleOut), "example.com/sample")
	if len(own) != 1 || own[0].Func != "example.com/sample.Header" || own[0].Line != 36 {
		t.Fatalf("own frames = %+v", own)
	}
	if got := Signature(ClassPanicIndex, "sample.Header", own); got != "panic-index:example.com/sample.Header" {
		t.Fatalf("signature = %q", got)
	}
	if got := Signature(ClassTimeout, "p.F", nil); got != "timeout:no-frames:p.F" {
		t.Fatalf("signature without frames = %q", got)
	}
}

func TestMessageStripsRecovered(t *testing.T) {
	want := "runtime error: slice bounds out of range [:4] with capacity 1"
	if got := Message(sampleOut); got != want {
		t.Fatalf("Message = %q", got)
	}
}

func TestParseCorpusFile(t *testing.T) {
	b, err := ParseCorpusFile([]byte("go test fuzz v1\n[]byte(\"a\\x00\\xff\")\n"))
	if err != nil || string(b) != "a\x00\xff" {
		t.Fatalf("got %q, %v", b, err)
	}
	if _, err := ParseCorpusFile([]byte("nope")); err == nil {
		t.Fatal("expected an error")
	}
}

func TestRubric(t *testing.T) {
	if r := Rubric(ClassPanicIndex, "p.Header", "index out of range", nil); r.Label != "DEFECT" {
		t.Errorf("index panic rated %s", r.Label)
	}
	if r := Rubric(ClassPanicOther, "p.MustParse", "bad", nil); r.Label != "BY-DESIGN" {
		t.Errorf("Must* panic rated %s", r.Label)
	}
	if r := Rubric(ClassTimeout, "p.F", "hang", nil); r.Label != "POSSIBLE VULNERABILITY" {
		t.Errorf("timeout rated %s", r.Label)
	}
	if r := Rubric(ClassMismatch, "p.F", "x", nil); r.Label != "NEEDS HUMAN" {
		t.Errorf("mismatch rated %s", r.Label)
	}
}

func TestScrub(t *testing.T) {
	if got := Scrub("at /work/mod/p.go:3", "/work/mod"); got != "at <module>/p.go:3" {
		t.Fatalf("Scrub = %q", got)
	}
}

func TestFramesOnlyFirstGoroutine(t *testing.T) {
	out := sampleOut + "\ngoroutine 6 [sleep]:\ntime.Sleep(0x1)\n\t/go/time.go:3\nmain.main()\n\t/x/main.go:9\n"
	for _, f := range Own(Frames(out), "m") {
		if f.Func == "main.main" {
			t.Fatalf("frame from another goroutine leaked in: %+v", f)
		}
	}
}

func TestSignatureNoFramesKeepsTargetsApart(t *testing.T) {
	a, b := Signature(ClassTimeout, "p.A", nil), Signature(ClassTimeout, "p.B", nil)
	if a == b {
		t.Fatalf("two targets share %q", a)
	}
	frames := []Frame{{Func: "m/p.F"}}
	if Signature(ClassTimeout, "p.A", frames) != Signature(ClassTimeout, "p.B", frames) {
		t.Fatal("with frames the identity is the frames, not the target")
	}
}

func TestResourceFlakyLabelAndNeverClassified(t *testing.T) {
	if got := Describe(ClassResourceFlaky); got != "fails only some of the time (slow or resource-heavy under load)" {
		t.Fatalf("%q", got)
	}
	// Classify names failures from output; resource-flaky only comes from repeated replay.
	for _, out := range []string{"crbx-fz: timeout", "fatal error: runtime: out of memory", "resource-flaky", ""} {
		if Classify(out) == ClassResourceFlaky {
			t.Fatalf("%q", out)
		}
	}
}
