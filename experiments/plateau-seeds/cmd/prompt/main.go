// Command prompt renders the deterministic constraint prompt for one stalled
// target from the `uncovered` JSON and the harness source. No network, no
// model call: it only writes a file.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/corpus"
	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/prompt"
	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/uncovered"
)

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("prompt", flag.ContinueOnError)
	var maps list
	in := fs.String("uncovered", "", "JSON written by the uncovered tool")
	harness := fs.String("harness", "", "Go file containing the Fuzz function")
	fn := fs.String("func", "", "Fuzz function name")
	label := fs.String("harness-label", "", "harness path shown in the prompt (default: --harness)")
	out := fs.String("o", "", "output file (required)")
	o := prompt.Options{}
	fs.IntVar(&o.MaxBlocks, "max-blocks", 0, "uncovered blocks listed (default 25)")
	fs.IntVar(&o.MaxFuncs, "max-funcs", 0, "functions whose source is included (default 3)")
	fs.IntVar(&o.MaxFuncLines, "max-func-lines", 0, "per-function line cap (default 150)")
	fs.IntVar(&o.NCand, "candidates", 0, "candidate files requested (default 20)")
	fs.IntVar(&o.MaxArgBytes, "max-arg-bytes", 0, "payload cap stated to the model (default 256)")
	fs.Var(&maps, "map", "importPrefix=dir mapping profile files to source (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *in == "" || *harness == "" || *fn == "" || *out == "" || len(maps) == 0 {
		fmt.Fprintln(os.Stderr, "prompt: --uncovered, --harness, --func, --map and -o are required")
		return 2
	}
	b, err := os.ReadFile(*in)
	if err != nil {
		return fail(err)
	}
	var rep uncovered.Report
	if err := json.Unmarshal(b, &rep); err != nil {
		return fail(fmt.Errorf("%s: %w", *in, err))
	}
	if rep.Schema != uncovered.Schema {
		return fail(fmt.Errorf("%s: schema %q, want %q", *in, rep.Schema, uncovered.Schema))
	}
	h, err := corpus.ParseHarness(*harness, *fn)
	if err != nil {
		return fail(err)
	}
	if o.Resolve, err = uncovered.MapResolver(maps); err != nil {
		return fail(err)
	}
	o.Report, o.Harness, o.HarnessLabel = &rep, h, *label
	if o.HarnessLabel == "" {
		o.HarnessLabel = *harness
	}
	text, err := prompt.Render(o)
	if err != nil {
		return fail(err)
	}
	if err := os.WriteFile(*out, []byte(text), 0o644); err != nil {
		return fail(err)
	}
	fmt.Fprintf(os.Stderr, "prompt: wrote %s (%d bytes, sha256 %x); no model was called\n", *out, len(text), sha256.Sum256([]byte(text)))
	return 0
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "prompt:", err)
	return 1
}
