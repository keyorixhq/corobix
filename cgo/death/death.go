// Package death runs a target in a child process and classifies how it ended.
//
// Native Go fuzzing treats a process that dies without a Go panic (abort(),
// exit(), SIGSEGV inside C, a sanitizer report) as a fuzzer failure, not as a
// finding, and the sanitizer reports are lost with it. This package turns the
// ending into one result word. It never returns or prints the child's output,
// so a reproducer's bytes are not leaked through a log: only the word, the
// signal name, the exit code and the sanitizer class.
package death

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Verdict is the one-word classification of how the child ended.
type Verdict string

const (
	Clean         Verdict = "clean"
	ExitNonzero   Verdict = "exit-nonzero"    // exit()/os.Exit with a nonzero code, no Go panic
	ExitZeroEarly Verdict = "exit-zero-early" // child exited 0 without reaching its end marker
	Abort         Verdict = "abort"           // SIGABRT with no sanitizer or Go report
	Segv          Verdict = "segv"            // SIGSEGV/SIGBUS with no sanitizer report
	CFault        Verdict = "c-fault"         // Go reported a fatal signal that arrived during cgo execution
	Signal        Verdict = "signal"          // any other fatal signal
	GoPanic       Verdict = "go-panic"
	GoFatal       Verdict = "go-fatal"       // "fatal error:" from the runtime
	Sanitizer     Verdict = "sanitizer"      // a sanitizer report; see Result.Class
	SigHandler    Verdict = "signal-handler" // Go runtime refused a C signal handler
	Timeout       Verdict = "timeout"
)

// EndMarker is printed by Child after the target returned normally. Without it
// a zero exit means the child called exit(0) from inside C.
const EndMarker = "crbx-fz-cgo:end\n"

// Result describes one child run. It deliberately holds no output text.
type Result struct {
	Verdict   Verdict
	ExitCode  int    // -1 when killed by a signal
	Signal    string // e.g. "SIGSEGV"
	Sanitizer string // "asan", "ubsan", "lsan", "tsan", "msan", "" otherwise
	Class     string // e.g. "heap-buffer-overflow", "heap-use-after-free", "detected-memory-leaks"
}

// Failed reports whether the verdict is anything other than Clean.
func (r Result) Failed() bool { return r.Verdict != Clean }

var (
	asanRe  = regexp.MustCompile(`ERROR: AddressSanitizer: ([A-Za-z0-9_-]+)`)
	lsanRe  = regexp.MustCompile(`ERROR: LeakSanitizer: ([A-Za-z0-9_ -]+)`)
	msanRe  = regexp.MustCompile(`WARNING: MemorySanitizer: ([A-Za-z0-9_-]+)`)
	tsanRe  = regexp.MustCompile(`WARNING: ThreadSanitizer: ([A-Za-z0-9_ -]+)`)
	goSigRe = regexp.MustCompile(`(?m)^(SIG[A-Z]+): `)
	ubsanRe = regexp.MustCompile(`\.(?:c|cc|cpp|h):\d+:\d+: runtime error: ([a-z ]+)`)
)

// maxCapture bounds how much child output is scanned, never returned.
const maxCapture = 4 << 20

type limited struct{ buf bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	if l.buf.Len() < maxCapture {
		room := maxCapture - l.buf.Len()
		if len(p) > room {
			l.buf.Write(p[:room])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

// RunBinary runs path with args and env (appended to the parent's) and
// classifies the ending. wantMarker should be true when the child prints
// EndMarker on success (RunSelf does).
func RunBinary(path string, args, env []string, timeout time.Duration, wantMarker bool) Result {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(os.Environ(), env...)
	var out limited
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	err := cmd.Run()
	text := out.buf.String()
	if ctx.Err() == context.DeadlineExceeded {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return Result{Verdict: Timeout, ExitCode: -1}
	}
	return classify(err, cmd.ProcessState, text, wantMarker)
}

func classify(err error, ps *os.ProcessState, text string, wantMarker bool) Result {
	r := Result{ExitCode: 0}
	var sig syscall.Signal
	var ee *exec.ExitError
	if err != nil {
		if !errors.As(err, &ee) {
			return Result{Verdict: Signal, ExitCode: -1, Signal: "start-failed"}
		}
	}
	if ps != nil {
		r.ExitCode = ps.ExitCode()
		if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			sig = ws.Signal()
			r.Signal = sigName(sig)
			r.ExitCode = -1
		}
	}
	// Sanitizer reports win: they say what was wrong, the signal only says it ended.
	switch {
	case asanRe.MatchString(text):
		r.Verdict, r.Sanitizer, r.Class = Sanitizer, "asan", asanRe.FindStringSubmatch(text)[1]
		return r
	case lsanRe.MatchString(text):
		r.Verdict, r.Sanitizer, r.Class = Sanitizer, "lsan", slug(lsanRe.FindStringSubmatch(text)[1])
		return r
	case msanRe.MatchString(text):
		r.Verdict, r.Sanitizer, r.Class = Sanitizer, "msan", msanRe.FindStringSubmatch(text)[1]
		return r
	case tsanRe.MatchString(text):
		r.Verdict, r.Sanitizer, r.Class = Sanitizer, "tsan", slug(tsanRe.FindStringSubmatch(text)[1])
		return r
	case ubsanRe.MatchString(text):
		r.Verdict, r.Sanitizer, r.Class = Sanitizer, "ubsan", slug(ubsanRe.FindStringSubmatch(text)[1])
		return r
	case strings.Contains(text, "without SA_ONSTACK"):
		r.Verdict = SigHandler
		return r
	case goSigRe.MatchString(text):
		// The Go runtime catches fatal signals and exits with status 2, so the
		// exit status alone would say "exit-nonzero". Read the signal from its report.
		r.Signal = goSigRe.FindStringSubmatch(text)[1]
		switch {
		case r.Signal == "SIGABRT":
			r.Verdict = Abort
		case strings.Contains(text, "signal arrived during cgo execution"):
			r.Verdict = CFault
		default:
			r.Verdict = Segv
		}
		return r
	case strings.Contains(text, "\nfatal error: ") || strings.HasPrefix(text, "fatal error: "):
		r.Verdict = GoFatal
		return r
	case strings.Contains(text, "\npanic: ") || strings.HasPrefix(text, "panic: "):
		r.Verdict = GoPanic
		return r
	}
	switch sig {
	case 0:
	case syscall.SIGABRT:
		r.Verdict = Abort
		return r
	case syscall.SIGSEGV, syscall.SIGBUS:
		r.Verdict = Segv
		return r
	default:
		r.Verdict = Signal
		return r
	}
	if r.ExitCode != 0 {
		r.Verdict = ExitNonzero
		return r
	}
	if wantMarker && !strings.Contains(text, strings.TrimSpace(EndMarker)) {
		r.Verdict = ExitZeroEarly
		return r
	}
	r.Verdict = Clean
	return r
}

func slug(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(strings.ToLower(s)), " ", "-")
}

func sigName(s syscall.Signal) string {
	switch s {
	case syscall.SIGABRT:
		return "SIGABRT"
	case syscall.SIGSEGV:
		return "SIGSEGV"
	case syscall.SIGBUS:
		return "SIGBUS"
	case syscall.SIGILL:
		return "SIGILL"
	case syscall.SIGFPE:
		return "SIGFPE"
	case syscall.SIGKILL:
		return "SIGKILL"
	case syscall.SIGTRAP:
		return "SIGTRAP"
	case syscall.SIGPIPE:
		return "SIGPIPE"
	case syscall.SIGTERM:
		return "SIGTERM"
	}
	return "SIG?"
}
