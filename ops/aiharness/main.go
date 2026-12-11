// Command aiharness asks an external model command for a fuzz harness of one
// function at a time and keeps the file only if the crbx-fz stages agree.
// See README.md. The tool holds no key and makes no network call.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func engineCommit(crbx string) string {
	abs, err := exec.LookPath(crbx)
	if err != nil {
		return "unknown"
	}
	out, err := exec.Command("go", "version", "-m", abs).Output()
	if err != nil {
		return "unknown"
	}
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "build" && strings.HasPrefix(f[1], "vcs.revision=") {
			return strings.TrimPrefix(f[1], "vcs.revision=")
		}
	}
	return "unknown"
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("aiharness", flag.ContinueOnError)
	fs.SetOutput(stderr)
	module := fs.String("module", "", "module root of the library (copied, never built in place)")
	lib := fs.String("lib", "", "library name, as in the lib column of the plan and functions.tsv")
	planPath := fs.String("plan", "", "pre-registration plan file (see README)")
	functions := fs.String("functions", "", "functions.tsv of ops/harness-gap; every plan function must be in it")
	report := fs.String("report", "", "report TSV to write; the audit directory is REPORT-audit next to it")
	only := fs.String("only", "", "comma-separated function ids to run (all must be in the plan)")
	cmd := fs.String("model-cmd", "", "command (run by /bin/sh -c) that reads the prompt on stdin and writes the reply on stdout")
	name := fs.String("model-name", "", "model name, recorded verbatim")
	version := fs.String("model-version", "", "model version, recorded verbatim")
	temp := fs.String("temperature", "", "temperature, recorded verbatim")
	mTimeout := fs.Duration("model-timeout", 5*time.Minute, "timeout of one model call")
	maxOut := fs.Int("max-output", 256<<10, "bytes of model output accepted")
	mEnv := fs.String("model-env", "", "comma-separated names of environment variables the model command may see (besides PATH, HOME, TMPDIR)")
	priceIn := fs.Float64("price-in", -1, "price per million input tokens (cost is unknown without both prices)")
	priceOut := fs.Float64("price-out", -1, "price per million output tokens")
	attempts := fs.Int("attempts", 3, "attempts per function, 1..3")
	threshold := fs.Float64("threshold", -1, "kill-rate threshold of health, 0..1, set before the run (required)")
	isolated := fs.Bool("isolated", false, "confirm this is an isolated zone: without it only the compile step runs")
	crbx := fs.String("crbx-fz", "crbx-fz", "path of the crbx-fz binary")
	hTime := fs.Duration("health-time", 5*time.Second, "health: fuzz time per changed copy")
	hMax := fs.Int("health-max", 20, "health: changed copies")
	pTime := fs.Duration("plant-time", 10*time.Second, "plant: fuzz time per fuzz function")
	sTimeout := fs.Duration("stage-timeout", 8*time.Minute, "timeout of one stage")
	workRoot := fs.String("work", "", "directory for throwaway copies (default TMPDIR)")
	keep := fs.Bool("keep-work", false, "keep the throwaway copies (they can hold crash inputs)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	bad := func(f string, a ...any) int { fmt.Fprintf(stderr, "aiharness: "+f+"\n", a...); return 2 }
	if *module == "" || *lib == "" || *planPath == "" || *report == "" || *cmd == "" {
		return bad("--module, --lib, --plan, --report and --model-cmd are required")
	}
	if *threshold < 0 || *threshold > 1 {
		return bad("--threshold (0..1) is required: it is set before the run")
	}
	if *attempts < 1 || *attempts > 3 {
		return bad("--attempts must be 1..3")
	}
	plan, err := LoadPlan(*planPath)
	if err != nil {
		return bad("%v", err)
	}
	if *functions != "" {
		if err := CheckFunctions(*functions, *lib, plan); err != nil {
			return bad("%v", err)
		}
	}
	var rows []PlanRow
	if *only == "" {
		for _, r := range plan.Rows {
			if r.Lib == *lib {
				rows = append(rows, r)
			}
		}
	}
	for _, id := range strings.Split(*only, ",") {
		if id == "" {
			continue
		}
		r, ok := plan.Find(*lib, id)
		if !ok {
			return bad("refused: %s/%s is not in the plan %s", *lib, id, *planPath)
		}
		rows = append(rows, r)
	}
	if len(rows) == 0 {
		return bad("no function of lib %s in the plan", *lib)
	}
	mod, err := filepath.Abs(*module)
	if err != nil {
		return bad("%v", err)
	}
	audit := auditDirFor(*report)
	if _, err := os.Stat(audit); err == nil {
		return bad("audit directory %s exists; it is never overwritten", audit)
	}
	if _, err := os.Stat(*report); err == nil {
		return bad("report %s exists; it is never overwritten", *report)
	}
	var passthru []string
	if *mEnv != "" {
		passthru = strings.Split(*mEnv, ",")
	}
	cfg := &Config{Module: mod, Lib: *lib, Plan: plan, Audit: audit, WorkRoot: *workRoot, Attempts: *attempts, Threshold: *threshold,
		EngineCommit: engineCommit(*crbx), KeepWork: *keep,
		Model:  &Model{Cmd: *cmd, Name: *name, Version: *version, Temperature: *temp, Timeout: *mTimeout, MaxOut: *maxOut, EnvAllow: passthru, PriceIn: *priceIn, PriceOut: *priceOut},
		Stages: &Stages{Crbx: *crbx, Isolated: *isolated, StageTimeout: *sTimeout, HealthTime: *hTime, HealthMax: *hMax, PlantTime: *pTime}}
	var results []FuncResult
	for _, r := range rows {
		fmt.Fprintf(stderr, "aiharness: %s\n", r.ID)
		results = append(results, cfg.RunFunction(r))
	}
	f, err := os.OpenFile(*report, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return bad("%v", err)
	}
	defer f.Close()
	WriteReport(f, results)
	WriteReport(stdout, results)
	return 0
}
