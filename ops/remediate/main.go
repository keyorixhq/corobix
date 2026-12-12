// Command remediate asks a language model (an external command) for a patch that
// fixes a failing Go fuzz harness, and counts the patch as a fix only if the
// reproducer failed before it and passes after it, the harness corpus and the
// module's tests pass, and go vet is clean. The engine has no part in it.
//
// It COMPILES AND RUNS the patched module: run it only in an isolated zone.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const usage = `usage: remediate --i-know-this-runs-generated-code --module DIR --pkg ./PATH --fuzz FuzzXxx --reproducer FILE --out NEWDIR
            --model-cmd PROG [--model-arg A]... --model-name N --model-version V --temperature T
            [--attempts 3] [--max-lines 80] [--max-message 2000] [--timeout 120s] [--step-timeout 5m] [--max-reply 65536]
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func main() { os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr)) }

func realMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("remediate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ack := fs.Bool("i-know-this-runs-generated-code", false, "required: the tool compiles and runs model-written code")
	o := Options{Model: &Model{}}
	var margs multi
	fs.StringVar(&o.Module, "module", "", "module directory (never modified)")
	fs.StringVar(&o.Pkg, "pkg", "", "package of the harness, relative to the module, e.g. ./parser")
	fs.StringVar(&o.Fuzz, "fuzz", "", "fuzz function name")
	fs.StringVar(&o.Repro, "reproducer", "", "file name inside testdata/fuzz/<fuzz> of the package")
	fs.StringVar(&o.Out, "out", "", "new output directory")
	fs.StringVar(&o.Model.Cmd, "model-cmd", "", "program that reads the prompt on stdin and writes the reply on stdout (no shell)")
	fs.Var(&margs, "model-arg", "argument of the model command (repeatable)")
	fs.StringVar(&o.Model.Name, "model-name", "", "model name, recorded verbatim")
	fs.StringVar(&o.Model.Version, "model-version", "", "model version, recorded verbatim")
	fs.StringVar(&o.Model.Temperature, "temperature", "", "temperature, recorded verbatim")
	fs.DurationVar(&o.Model.Timeout, "timeout", 120*time.Second, "model command timeout")
	fs.IntVar(&o.Model.MaxReply, "max-reply", 64<<10, "reply size cap in bytes")
	fs.IntVar(&o.Attempts, "attempts", 3, "model attempts")
	fs.IntVar(&o.MaxLines, "max-lines", 80, "largest accepted patch in changed lines")
	fs.IntVar(&o.MaxMessage, "max-message", 2000, "failure message bytes shown to the model")
	fs.DurationVar(&o.StepTimeout, "step-timeout", 5*time.Minute, "timeout of each go command")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	o.Model.Args = margs
	m := o.Model
	if fs.NArg() != 0 || o.Module == "" || o.Pkg == "" || o.Fuzz == "" || o.Repro == "" || o.Out == "" || m.Cmd == "" ||
		m.Name == "" || m.Version == "" || m.Temperature == "" || o.Attempts < 1 || o.Attempts > 9 || o.MaxLines < 1 ||
		o.MaxMessage < 1 || m.Timeout <= 0 || m.MaxReply <= 0 || o.StepTimeout <= 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if !*ack {
		fmt.Fprintln(stderr, "remediate: refusing to run. This tool compiles and runs the module and model-written patches; pass --i-know-this-runs-generated-code and run it in an isolated zone only.")
		return 2
	}
	rep, err := Run(o)
	if err != nil {
		fmt.Fprintln(stderr, "remediate:", err)
		return 2
	}
	fmt.Fprintln(stdout, rep.Verdict)
	if rep.Outcome == "verified-fix" {
		return 0
	}
	return 1
}
