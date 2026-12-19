// fuzz-sched: bandit + risk-prior slice scheduler for fuzz-runner.sh (SCHED=bandit).
//
//	fuzz-sched plan   -history H.json -targets T.txt [-meta M.json] [-config C.json] [-algo ucb1|exp3] [-seed N] [-json]
//	fuzz-sched record -history H.json -target FuzzX -seconds S -cores C -new-interesting N [-execs E] [-crashes K] [-corpus-total T] [-keep 5000]
//	fuzz-sched score  -targets T.txt [-meta M.json] [-config C.json]
//	fuzz-sched sim    [-seeds 20] [-hours 168] [-cores 4] [-config C.json]
//
// plan prints "target<TAB>seconds<TAB>reason" (or the full JSON with -json); diagnostics go
// to stderr. Exit codes: 0 ok, 2 bad usage or input (message says what to fix).
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errw, "fuzz-sched: usage: fuzz-sched plan|record|score|sim [flags] (see the header of main.go)")
		return 2
	}
	var err error
	switch args[0] {
	case "plan":
		err = cmdPlan(args[1:], out, errw)
	case "record":
		err = cmdRecord(args[1:], errw)
	case "score":
		err = cmdScore(args[1:], out)
	case "sim":
		err = cmdSim(args[1:], out)
	default:
		err = fmt.Errorf("unknown command %q (plan|record|score|sim)", args[0])
	}
	if err != nil {
		fmt.Fprintf(errw, "fuzz-sched: %v\n", err)
		return 2
	}
	return 0
}

func cmdPlan(args []string, out, errw io.Writer) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(errw)
	hist := fs.String("history", "", "history JSON (missing file = empty history)")
	tfile := fs.String("targets", "", "file with one target (Fuzz function) name per line")
	mfile := fs.String("meta", "", "optional per-target prior inputs JSON")
	cfile := fs.String("config", "", "weights file (default: embedded weights.v1.json)")
	algo := fs.String("algo", "", "ucb1|exp3 (default: config algo)")
	seed := fs.Uint64("seed", 1, "RNG seed (same inputs + seed = same plan)")
	asJSON := fs.Bool("json", false, "print the full plan with per-target rows")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := LoadConfig(*cfile)
	if err != nil {
		return err
	}
	targets, err := readTargets(*tfile)
	if err != nil {
		return err
	}
	meta, err := readMeta(*mfile)
	if err != nil {
		return err
	}
	h, err := readHistory(*hist)
	if err != nil {
		return err
	}
	p, err := MakePlan(cfg, *algo, h, targets, meta, *seed)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(p)
	}
	fmt.Fprintf(errw, "fuzz-sched: %s %ds (%s) from %d recorded slices over %d targets\n", p.Target, p.Seconds, p.Reason, len(h.Slices), len(p.Arms))
	_, err = fmt.Fprintf(out, "%s\t%d\t%s\n", p.Target, p.Seconds, p.Reason)
	return err
}

func cmdRecord(args []string, errw io.Writer) error {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(errw)
	hist := fs.String("history", "", "history JSON to append to (created if missing)")
	var s Slice
	fs.StringVar(&s.Target, "target", "", "Fuzz function name")
	fs.IntVar(&s.Seconds, "seconds", 0, "slice length actually run")
	fs.IntVar(&s.Cores, "cores", 1, "cores used (-parallel)")
	fs.IntVar(&s.NewInteresting, "new-interesting", 0, "new interesting inputs reported in this slice")
	fs.Int64Var(&s.Execs, "execs", 0, "executions in this slice (optional)")
	fs.IntVar(&s.Crashes, "crashes", 0, "failing inputs written in this slice")
	fs.IntVar(&s.CorpusTotal, "corpus-total", 0, "corpus size after the slice (optional)")
	keep := fs.Int("keep", 5000, "keep only the newest N slices")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *hist == "" || s.Target == "" || s.Seconds <= 0 || s.NewInteresting < 0 || s.Crashes < 0 || s.Cores < 1 {
		return fmt.Errorf("record needs -history, -target, -seconds > 0, -cores >= 1 and non-negative counts")
	}
	h, err := readHistory(*hist)
	if err != nil {
		return err
	}
	for _, o := range h.Slices {
		s.Seq = max(s.Seq, o.Seq+1)
	}
	s.Seq = max(s.Seq, 1)
	h.Version = historyVersion
	h.Slices = append(h.Slices, s)
	if *keep > 0 && len(h.Slices) > *keep {
		h.Slices = h.Slices[len(h.Slices)-*keep:]
	}
	return writeJSONAtomic(*hist, h)
}

func cmdScore(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("score", flag.ContinueOnError)
	tfile := fs.String("targets", "", "file with one target name per line")
	mfile := fs.String("meta", "", "optional per-target prior inputs JSON")
	cfile := fs.String("config", "", "weights file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := LoadConfig(*cfile)
	if err != nil {
		return err
	}
	targets, err := readTargets(*tfile)
	if err != nil {
		return err
	}
	meta, err := readMeta(*mfile)
	if err != nil {
		return err
	}
	rows, err := cfg.Prior.Priors(uniqSorted(targets), meta)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "target\tchurn\tsink\ttrust\tsurvivors\tuncovered\tscore\tprior")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\n", r.Target, r.Churn, r.Sink, r.Trust, r.Survivors, r.Uncovered, r.Score, r.Prior)
	}
	return tw.Flush()
}

func cmdSim(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sim", flag.ContinueOnError)
	seeds := fs.Int("seeds", 20, "number of seeds")
	hours := fs.Int("hours", 168, "budget per run, hours of schedule time")
	cores := fs.Int("cores", 4, "cores per run")
	cfile := fs.String("config", "", "weights file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := LoadConfig(*cfile)
	if err != nil {
		return err
	}
	if *seeds < 1 || *hours < 1 || *cores < 1 {
		return fmt.Errorf("sim needs -seeds, -hours and -cores >= 1")
	}
	rows, err := RunSim(cfg, *seeds, *hours*3600, *cores)
	if err != nil {
		return err
	}
	WriteSim(out, rows, *seeds, *hours*3600, *cores)
	return nil
}

func readTargets(path string) ([]string, error) {
	if path == "" {
		return nil, fmt.Errorf("-targets <file> is required (one Fuzz function name per line)")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read targets: %w", err)
	}
	defer f.Close()
	var t []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" && !strings.HasPrefix(l, "#") {
			t = append(t, l)
		}
	}
	return t, sc.Err()
}

func readMeta(path string) (map[string]Meta, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read meta: %w", err)
	}
	var m map[string]Meta
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("parse meta %s: %w", path, err)
	}
	return m, nil
}

// readHistory returns an empty history when the file does not exist yet (first slice).
func readHistory(path string) (History, error) {
	h := History{Version: historyVersion}
	if path == "" {
		return h, nil
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return h, nil
	}
	if err != nil {
		return h, fmt.Errorf("read history: %w", err)
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return h, fmt.Errorf("parse history %s (fix or move it aside): %w", path, err)
	}
	return h, nil
}

func writeJSONAtomic(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
