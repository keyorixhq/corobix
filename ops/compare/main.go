// compare joins the result files of SAST, sastllm, plant and an optional
// review onto one defect list. It runs nothing: it only reads files. No crash
// input is ever read: defect ids and file:line only.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
)

const usage = `usage: compare --defects defects.tsv [--sast-compare FILE] [--sastllm-eval FILE]
               [--plant-results FILE [--plant-controls FILE] [--gen G] [--lib L]] [--review FILE]
               [--json-out FILE] [--md-out FILE]
Reads result files only; prints the markdown table (and JSON to --json-out).`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	defects := fs.String("defects", "", "defects.tsv (id, file:line)")
	sastF := fs.String("sast-compare", "", "output of `crbx-fz sast compare --json`")
	llmF := fs.String("sastllm-eval", "", "output of `sastllm eval --json`")
	plantF := fs.String("plant-results", "", "plant results.tsv (or a JSON list of {defect,outcome})")
	ctlF := fs.String("plant-controls", "", "plant controls.tsv (a failed control makes its rows not-run)")
	gen := fs.String("gen", "", "only plant rows of this gen")
	lib := fs.String("lib", "", "only plant rows of this lib")
	reviewF := fs.String("review", "", "one JSON object per line: {\"id\",\"found\":\"yes|no|partial\"}")
	jsonOut := fs.String("json-out", "", "write the table as JSON to this new file")
	mdOut := fs.String("md-out", "", "write the markdown to this new file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *defects == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "compare:", err); return 2 }
	ds, err := ReadDefects(*defects)
	if err != nil {
		return fail(err)
	}
	in := map[string]map[string]string{}
	load := func(name, path string, f func() (map[string]string, error)) error {
		if path == "" {
			return nil
		}
		m, err := f()
		if err != nil {
			return err
		}
		in[name] = m
		return nil
	}
	for _, e := range []error{
		load("sast", *sastF, func() (map[string]string, error) { return ReadSast(*sastF) }),
		load("sast+llm", *llmF, func() (map[string]string, error) { return ReadLLM(*llmF) }),
		load("fuzz", *plantF, func() (map[string]string, error) { return ReadPlant(*plantF, *gen, *lib, *ctlF) }),
		load("review", *reviewF, func() (map[string]string, error) { return ReadReview(*reviewF) }),
	} {
		if e != nil {
			return fail(e)
		}
	}
	t, err := Build(ds, in)
	if err != nil {
		return fail(err)
	}
	if *jsonOut != "" {
		b, _ := json.MarshalIndent(t, "", "  ")
		if err := writeNew(*jsonOut, append(b, '\n')); err != nil {
			return fail(err)
		}
	}
	md := []byte(t.Markdown())
	if *mdOut != "" {
		if err := writeNew(*mdOut, md); err != nil {
			return fail(err)
		}
		return 0
	}
	stdout.Write(md)
	return 0
}

func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
