// Package triage turns raw failures from the fuzzer into findings a developer
// can read: one entry per root cause, a class from a closed vocabulary, a
// plain-language rating with the rule that produced it, and a way to reproduce.
//
// Everything here is deterministic. The AI layer (internal/ai) may later write
// the explanation text and propose a rating, but it never replaces the class,
// the signature or the reproduction count, which are measured.
package triage

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Classes is the closed failure vocabulary.
const (
	ClassPanicIndex  = "panic-index"
	ClassPanicNil    = "panic-nil"
	ClassPanicOther  = "panic-other"
	ClassStack       = "stack-overflow"
	ClassOOM         = "out-of-memory"
	ClassAlloc       = "unbounded-allocation"
	ClassTimeout     = "timeout"
	ClassSuperlinear = "superlinear-cost"
	ClassMismatch    = "oracle-mismatch"
	ClassSibling     = "sibling-mismatch"
	ClassUnknown     = "unclassified"
	// ClassResourceFlaky is not a finding class and Classify never returns it: it is the verdict
	// of the repeated quiet replay of a timeout or out-of-memory failure that did not fail every
	// time (package run). It is reported in its own section and kept out of findings and SARIF.
	ClassResourceFlaky = "resource-flaky"
	// Failures on the C side of a cgo package. Go's own fuzzer cannot see them
	// unless the build uses a sanitizer (quick --asan); a crash in C kills the
	// process without a Go panic.
	ClassCSanitizer = "c-sanitizer"
	ClassCFault     = "c-fault"
)

var (
	sanitizerRe = regexp.MustCompile(`(?m)(?:ERROR|WARNING): (?:Address|Leak|Memory|Thread)Sanitizer: |\S+\.(?:c|cc|cpp|h):\d+:\d+: runtime error: `)
	cSignalRe   = regexp.MustCompile(`fatal error: unexpected signal|SIG(?:SEGV|ABRT|BUS|FPE|ILL): `)
)

// isCFault reports a crash inside C code: a fatal signal with a cgo call on the
// stack and no Go panic. A Go nil dereference also prints SIGSEGV, but it comes
// with a "panic:" line, which is how the two are told apart.
func isCFault(out string) bool {
	return !strings.Contains(out, "panic:") && cSignalRe.MatchString(out) &&
		(strings.Contains(out, "runtime.cgocall") || strings.Contains(out, "_cgo_"))
}

// Classify names the failure in go test output.
func Classify(out string) string {
	switch {
	case strings.Contains(out, "crbx-fz: SUPERLINEAR"):
		return ClassSuperlinear
	case strings.Contains(out, "crbx-fz: bounded-allocation"):
		return ClassAlloc
	case strings.Contains(out, "crbx-fz: timeout"):
		return ClassTimeout
	case strings.Contains(out, "crbx-fz: out-of-memory guard"), strings.Contains(out, "fatal error: runtime: out of memory"):
		return ClassOOM
	case strings.Contains(out, "crbx-fz: ORACLE-MISMATCH: sibling"):
		return ClassSibling
	case strings.Contains(out, "crbx-fz: ORACLE-MISMATCH"):
		return ClassMismatch
	case sanitizerRe.MatchString(out):
		return ClassCSanitizer
	case isCFault(out):
		return ClassCFault
	case strings.Contains(out, "goroutine stack exceeds"), strings.Contains(out, "stack overflow"):
		return ClassStack
	case strings.Contains(out, "index out of range"), strings.Contains(out, "slice bounds out of range"):
		return ClassPanicIndex
	case strings.Contains(out, "nil pointer dereference"), strings.Contains(out, "invalid memory address"):
		return ClassPanicNil
	case strings.Contains(out, "panic:"):
		return ClassPanicOther
	}
	return ClassUnknown
}

var (
	hexArgs  = regexp.MustCompile(`\((?:0x[0-9a-f]+|\.\.\.|[0-9a-fx, .]+)*\)$`)
	frameLoc = regexp.MustCompile(`^\t(\S+?):(\d+)`)
)

// Frame is one stack frame.
type Frame struct {
	Func, File string
	Line       int
}

// Frames extracts the stack of the first panic or fatal error, innermost first.
func Frames(out string) []Frame {
	// Only the first goroutine's stack: later ones (the watchdog, the test
	// runner's sleepers) are not where the failure happened.
	if i := strings.Index(out, "\ngoroutine "); i >= 0 {
		out = out[i+1:]
		if j := strings.Index(out, "\n\n"); j >= 0 {
			out = out[:j]
		}
	}
	lines := strings.Split(out, "\n")
	var fr []Frame
	for i := 0; i+1 < len(lines); i++ {
		l := lines[i]
		if l == "" || l[0] == '\t' || l[0] == ' ' || !strings.Contains(l, "(") {
			continue
		}
		m := frameLoc.FindStringSubmatch(lines[i+1])
		if m == nil {
			continue
		}
		n, _ := strconv.Atoi(m[2])
		fr = append(fr, Frame{Func: strings.TrimSpace(hexArgs.ReplaceAllString(l, "")), File: m[1], Line: n})
	}
	return fr
}

// Own returns the frames that belong to the code under test: not the Go
// runtime, the testing package, or crbx-fz's own harness.
func Own(fr []Frame, module string) []Frame {
	var out []Frame
	for _, f := range fr {
		switch {
		case strings.HasPrefix(f.Func, "runtime."), strings.HasPrefix(f.Func, "testing."),
			strings.Contains(f.Func, "crbxfzharness"), strings.Contains(f.Func, "/.crbx-fz/harness/"), strings.HasPrefix(f.Func, "reflect."), strings.HasPrefix(f.Func, "panic("),
			strings.HasPrefix(f.Func, "created by"), strings.Contains(f.File, "/crbxfz_guard"):
			continue
		}
		out = append(out, f)
	}
	return out
}

// Signature is the identity of a root cause: class plus the innermost three
// frames of the code under test (function names only: line numbers move). When
// the failure has no frame of the code under test (a hard worker death, a cost
// found by the harness), the fuzzed target stands in for the frames: without it
// every such failure of a class would share one identity and be merged.
func Signature(class, target string, own []Frame) string {
	var parts []string
	for i, f := range own {
		if i == 3 {
			break
		}
		parts = append(parts, f.Func)
	}
	if len(parts) == 0 {
		return class + ":no-frames:" + target
	}
	return class + ":" + strings.Join(parts, "<")
}

var panicLine = regexp.MustCompile(`(?m)^(?:panic: |fatal error: )(.*)$|^\s+(crbx-fz: .*)$`)

// Message is the one-line description of the failure.
func Message(out string) string {
	if m := sanitizerRe.FindStringIndex(out); m != nil {
		s := out[m[0]:]
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[:i]
		}
		return strings.TrimSpace(s)
	}
	for _, m := range panicLine.FindAllStringSubmatch(out, -1) {
		s := m[1] + m[2]
		if i := strings.Index(s, " [recovered"); i >= 0 {
			s = s[:i]
		}
		if s != "" {
			return strings.TrimSpace(s)
		}
	}
	if i := strings.Index(out, "crbx-fz: "); i >= 0 {
		return strings.SplitN(out[i:], "\n", 2)[0]
	}
	return "see the output file"
}

// Rating is a plain-language verdict and the rule behind it.
type Rating struct{ Label, Rule, Confidence string }

// Rubric rates a finding. The rubric is deliberately small and its reasoning is
// printed next to every verdict so a reader can disagree with the rule instead
// of with a model.
func Rubric(class, fn, msg string, own []Frame) Rating {
	low := strings.ToLower(msg)
	if strings.HasPrefix(fn, "Must") || strings.Contains(fn, ".Must") ||
		strings.Contains(low, "must be") || strings.Contains(low, "invalid argument") || strings.Contains(low, "programmer error") {
		return Rating{"BY-DESIGN", "The function panics on purpose for wrong use (Must* or an argument check). Check whether the input could come from outside the program.", "medium"}
	}
	switch class {
	case ClassPanicIndex, ClassPanicNil:
		return Rating{"DEFECT", "A library function crashed the program on input it should reject with an error. Anyone passing untrusted data to it can be crashed.", "high"}
	case ClassPanicOther:
		return Rating{"NEEDS HUMAN", "The function panicked with its own message. It is a defect if the input can come from outside the program and a deliberate guard if not.", "low"}
	case ClassStack, ClassOOM, ClassAlloc, ClassTimeout, ClassSuperlinear:
		return Rating{"POSSIBLE VULNERABILITY", "A small input makes the program use far more memory, time or stack than it should. This is a denial of service when the input is untrusted; if only trusted callers pass input it is a robustness bug.", "medium"}
	case ClassSibling:
		return Rating{"NEEDS HUMAN", "Two forms of one entry point (for example Parse and ParseString) gave different answers for the same input. One of them is wrong unless the difference is documented; a person has to read both and say which.", "medium"}
	case ClassCSanitizer:
		return Rating{"POSSIBLE VULNERABILITY", "A sanitizer reported a memory error in C code reached through the Go API (the report names the kind). Memory errors in C can be exploitable when the input is untrusted; check that the input can come from outside the program.", "high"}
	case ClassCFault:
		return Rating{"POSSIBLE VULNERABILITY", "The process was killed by a fatal signal inside C code, with no Go panic. A crash in C on untrusted input is at least a denial of service; run again with --asan to learn the kind of memory error.", "medium"}
	case ClassMismatch:
		return Rating{"NEEDS HUMAN", "Decoding what the encoder wrote did not give the same value back. Encoders are allowed to be narrower than decoders, so a person has to say whether this is a bug or documented behavior.", "low"}
	}
	return Rating{"NEEDS HUMAN", "The failure did not match a known class.", "low"}
}

// Describe is the plain-language headline of a class.
func Describe(class string) string {
	return map[string]string{
		ClassPanicIndex:  "crashes with an out-of-range index or slice bound",
		ClassPanicNil:    "crashes on a nil value",
		ClassPanicOther:  "panics",
		ClassStack:       "runs out of stack (unbounded recursion)",
		ClassOOM:         "uses all available memory",
		ClassAlloc:       "allocates far more memory than the input size justifies",
		ClassTimeout:     "does not finish (hang or very slow)",
		ClassSuperlinear: "gets disproportionately slower as the input grows",
		ClassMismatch:    "does not give the same value back after an encode and decode",
		ClassSibling:     "gives different answers through two forms of the same entry point",
		ClassCSanitizer:  "triggers a memory error in C code (reported by a sanitizer)",
		ClassCFault:      "crashes inside C code with a fatal signal",
		ClassUnknown:     "fails",
		// Not a finding: the label of the separate section.
		ClassResourceFlaky: "fails only some of the time (slow or resource-heavy under load)",
	}[class]
}

// ParseCorpusFile reads a `go test fuzz v1` file with one []byte or string value.
func ParseCorpusFile(b []byte) ([]byte, error) {
	s := string(b)
	lines := strings.SplitN(s, "\n", 3)
	if len(lines) < 2 || !strings.HasPrefix(lines[0], "go test fuzz v1") {
		return nil, fmt.Errorf("not a go fuzz corpus file")
	}
	v := strings.TrimSpace(lines[1])
	for _, p := range []string{"[]byte(", "string("} {
		if strings.HasPrefix(v, p) && strings.HasSuffix(v, ")") {
			u, err := strconv.Unquote(v[len(p) : len(v)-1])
			if err != nil {
				return nil, err
			}
			return []byte(u), nil
		}
	}
	return nil, fmt.Errorf("unsupported corpus value %q", v)
}
