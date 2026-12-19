// Command keep replays quarantined candidates under coverage and keeps only
// those that add coverage over the current corpus. It EXECUTES the harness
// over model-written seeds, so it runs only on an isolated runner (see
// PLATEAU_KEEP_ISOLATED) and never on darwin.
package main

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"time"

	"github.com/keyorixhq/corobix-private/experiments/plateau-seeds/internal/keep"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("keep", flag.ContinueOnError)
	pkg := fs.String("pkg", "", "harness package directory (a clean scratch checkout)")
	fn := fs.String("func", "", "Fuzz function name")
	coverpkg := fs.String("coverpkg", "", "-coverpkg value: the library packages whose coverage counts")
	corpusDir := fs.String("corpus", "", "current corpus directory (baseline); empty = f.Add seeds only")
	q := fs.String("quarantine", "", "intake quarantine directory")
	out := fs.String("out", "", "output directory for kept seeds and keep.json")
	inc := fs.String("include", "", "regexp: count only profile files matching")
	timeout := fs.Duration("timeout", 10*time.Minute, "per-replay timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *pkg == "" || *fn == "" || *q == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "keep: --pkg, --func, --quarantine and --out are required")
		return 2
	}
	if why := keep.Allowed(runtime.GOOS, os.Getenv); why != "" {
		fmt.Fprintln(os.Stderr, "keep:", why)
		return 3
	}
	o := keep.Options{
		Replayer:  keep.GoTest{PkgDir: *pkg, Fuzz: *fn, CoverPkg: *coverpkg, Timeout: *timeout},
		CorpusDir: *corpusDir, Quarantine: *q, OutDir: *out, Log: os.Stderr,
	}
	if *inc != "" {
		re, err := regexp.Compile(*inc)
		if err != nil {
			fmt.Fprintln(os.Stderr, "keep:", err)
			return 1
		}
		o.Include = re
	}
	rep, err := keep.Run(o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "keep:", err)
		return 1
	}
	fmt.Printf("kept=%d of %d candidates, covered blocks %d -> %d (+%d), harness_failed=%d, report=%s/keep.json\n",
		len(rep.Kept), rep.Candidates, rep.BaseCovered, rep.Measured, rep.DeltaBlocks, len(rep.Failed), *out)
	return 0
}
