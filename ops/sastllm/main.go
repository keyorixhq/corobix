// Command sastllm reviews static-analysis findings with a language model that
// runs as an external command, and measures the result on planted defects.
// The engine has no part in it: this tool only imports engine/sast to reuse
// the finding format and the line-overlap rule.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const usage = `usage: sastllm run --candidates FILE --module DIR --out NEWDIR --model-cmd PROG [--model-arg A]... [--model-env NAME]...
              --model-name N --model-version V --temperature T [--window 40] [--passes N] [--timeout 120s]
              [--max-reply 65536] [--price-in P] [--price-out P] [--json]
       sastllm eval --candidates FILE [--candidates FILE]... --defects DIR [--window 0] [--json]
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func main() { os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr)) }

func realMain(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:], stdout, stderr)
	case "eval":
		return cmdEval(args[1:], stdout, stderr)
	}
	fmt.Fprint(stderr, usage)
	return 2
}

func cmdRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cand := fs.String("candidates", "", "candidates JSON of `crbx-fz sast ingest` (only read)")
	module := fs.String("module", "", "module directory")
	out := fs.String("out", "", "new output directory")
	var margs multi
	m := &Model{}
	fs.StringVar(&m.Cmd, "model-cmd", "", "program that reads the prompt on stdin and writes the reply on stdout (run directly, not by a shell)")
	fs.Var(&margs, "model-arg", "argument of the model command (repeatable)")
	var menv multi
	fs.Var(&menv, "model-env", "name of an environment variable passed from this environment to the model command (repeatable; credential-like names refused; must be set)")
	fs.StringVar(&m.Name, "model-name", "", "model name, recorded verbatim")
	fs.StringVar(&m.Version, "model-version", "", "model version, recorded verbatim")
	fs.StringVar(&m.Temperature, "temperature", "", "temperature, recorded verbatim")
	fs.DurationVar(&m.Timeout, "timeout", 120*time.Second, "per finding")
	fs.IntVar(&m.MaxReply, "max-reply", 64<<10, "reply size cap in bytes")
	fs.Float64Var(&m.PriceIn, "price-in", 0, "price per million input tokens")
	fs.Float64Var(&m.PriceOut, "price-out", 0, "price per million output tokens")
	window := fs.Int("window", 40, "source lines each side of the finding")
	passes := fs.Int("passes", 1, "independent model calls per finding; a drop needs all of them to drop, any keep keeps, otherwise unsure")
	asJSON := fs.Bool("json", false, "summary as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	m.Args = margs
	if fs.NArg() != 0 || *cand == "" || *module == "" || *out == "" || m.Cmd == "" ||
		m.Name == "" || m.Version == "" || m.Temperature == "" || *window < 0 || *passes < 1 || *passes > 9 || m.Timeout <= 0 || m.MaxReply <= 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err := m.SetEnv(menv); err != nil {
		fmt.Fprintln(stderr, "sastllm run:", err)
		return 2
	}
	cs, err := ReadCandidates(*cand)
	if err != nil {
		fmt.Fprintln(stderr, "sastllm run:", err)
		return 1
	}
	s, err := Process(cs, Options{Module: *module, Window: *window, Model: m, Passes: *passes}, *out)
	if err != nil {
		fmt.Fprintln(stderr, "sastllm run:", err)
		return 1
	}
	if *asJSON {
		json.NewEncoder(stdout).Encode(s)
	} else {
		fmt.Fprintf(stdout, "reviewed %d: keep %d, drop %d, unsure %d (of which reply rejected or no context: %d); tokens in %d out %d, cost %.4f\n",
			s.Total, s.Keep, s.Drop, s.Unsure, s.Rejected, s.TokensIn, s.TokensOut, s.Cost)
		if *passes > 1 {
			fmt.Fprintf(stdout, "passes %d: %d findings with differing verdicts\n", *passes, s.Disagree)
		}
	}
	return 0
}

func cmdEval(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var files multi
	fs.Var(&files, "candidates", "reviewed candidates (findings.json, dropped.json of a run; repeatable)")
	defects := fs.String("defects", "", "plant defects directory (patches/<id>.patch)")
	window := fs.Int("window", 0, "as `crbx-fz sast compare --window`")
	asJSON := fs.Bool("json", false, "JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || len(files) == 0 || *defects == "" || *window < 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var all []Cand
	for _, f := range files {
		cs, err := ReadCandidates(f)
		if err != nil {
			fmt.Fprintln(stderr, "sastllm eval:", err)
			return 1
		}
		all = append(all, cs...)
	}
	r, err := Eval(all, *defects, *window)
	if err != nil {
		fmt.Fprintln(stderr, "sastllm eval:", err)
		return 1
	}
	if *asJSON {
		json.NewEncoder(stdout).Encode(r)
	} else {
		fmt.Fprint(stdout, r.Text())
	}
	return 0
}
