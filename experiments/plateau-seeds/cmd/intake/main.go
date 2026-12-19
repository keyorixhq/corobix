// Command intake validates model-written seed candidates and copies the
// accepted ones into a quarantine directory with a manifest. It parses files
// as data; it never runs a harness or any candidate content.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/corpus"
	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/intake"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("intake", flag.ContinueOnError)
	harness := fs.String("harness", "", "Go file containing the Fuzz function")
	fn := fs.String("func", "", "Fuzz function name")
	in := fs.String("in", "", "directory of candidate files (one candidate per file)")
	q := fs.String("quarantine", "", "output quarantine directory (must not exist or be empty)")
	o := intake.Options{}
	fs.Int64Var(&o.MaxFileBytes, "max-file-bytes", intake.DefaultMaxFile, "reject files larger than this")
	fs.IntVar(&o.MaxArgBytes, "max-arg-bytes", intake.DefaultMaxArg, "reject string/[]byte payloads larger than this")
	fs.IntVar(&o.MaxFiles, "max-files", intake.DefaultMaxFiles, "look at no more than this many files")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *harness == "" || *fn == "" || *in == "" || *q == "" {
		fmt.Fprintln(os.Stderr, "intake: --harness, --func, --in and --quarantine are required")
		return 2
	}
	h, err := corpus.ParseHarness(*harness, *fn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "intake:", err)
		return 1
	}
	o.Harness, o.Types, o.ExistingSeed = h.Name, h.Types, h.Seeds
	o.InDir, o.Quarantine, o.Log = *in, *q, os.Stderr
	m, err := intake.Run(o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "intake:", err)
		return 1
	}
	fmt.Printf("accepted=%d rejected=%d manifest=%s/%s\n", len(m.Accepted), len(m.Rejected), *q, intake.ManifestName)
	return 0
}
