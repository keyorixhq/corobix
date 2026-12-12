// starve-replay: starved replay mode of the reproduction contract
// (docs/design/2026-12-10-starved-replay-mode.md). It builds a test binary
// once, runs P copies at nice 19 with -test.cpu 1 and writes one record.
// Standard library only. Output of the test binary is parsed and dropped:
// no input byte, message text or environment is written anywhere.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxP        = 64
	maxK        = 1000
	maxWallHard = 4 * time.Hour
)

var defaultSerial = []string{"pgx", "postgres", "mongo"}
var defaultMarkers = []string{"KEYORIX_TEST_PG_DSN", "CR_PG_DSN"}

var identRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
var classRE = regexp.MustCompile(`^[A-Za-z0-9 _.:-]{1,64}$`)

type Copy struct {
	Index    int           `json:"index"`
	Status   string        `json:"status"` // ok | failures | vacuous | exit-without-fail-line | build-error | killed-wall-cap | gate-denied | not-started
	ExitCode int           `json:"exit_code"`
	Runs     int           `json:"runs"`
	Fails    int           `json:"fails"`
	WallS    float64       `json:"wall_s"`
	Failures []FailureLine `json:"failure_lines,omitempty"`
}

type InputRef struct {
	Name     string `json:"name"`
	SHA256   string `json:"sha256"`
	SHA256Of string `json:"sha256_of"` // file | name
}

type Machine struct {
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Cores     int    `json:"cores"`
	GoVersion string `json:"go_version"`
}

type Params struct {
	P            int      `json:"p"`
	K            int      `json:"k"`
	Nice         int      `json:"nice"`
	TestCPU      int      `json:"test_cpu"`
	Serial       bool     `json:"serial"`
	SerialReason string   `json:"serial_reason,omitempty"`
	TargetRuns   int      `json:"target_runs"`
	MaxWallS     float64  `json:"max_wall_s"`
	MaxConc      int      `json:"max_concurrent_observed"`
	Limits       []string `json:"limits"`
}

type Record struct {
	Schema       string    `json:"schema"`
	Function     string    `json:"function"`
	Package      string    `json:"package"`
	FailureClass string    `json:"failure_class,omitempty"`
	Input        *InputRef `json:"input,omitempty"`
	Mode         string    `json:"mode"`
	Runs         int       `json:"runs"`
	Fails        int       `json:"fails"`
	Commit       string    `json:"commit"`
	Date         string    `json:"date"`
	Arch         string    `json:"arch"`
	Machine      Machine   `json:"machine"`
	Params       Params    `json:"params"`
	WallS        float64   `json:"wall_s"`
	// SecondsPerRunMean: mean over copies of (copy wall / copy runs); inflated by contention.
	// SecondsPerRunThroughput: total wall / total runs; the cost basis for the 300-run budget.
	SecondsPerRunMean       float64 `json:"seconds_per_run_copy_mean"`
	SecondsPerRunThroughput float64 `json:"seconds_per_run_throughput"`
	Bound                   Bound   `json:"bound"`
	Derived                 string  `json:"derived"`
	Incomplete              bool    `json:"incomplete"`
	Copies                  []Copy  `json:"copies"`
}

type config struct {
	pkg, fn, input, inputFile, failureClass string
	p, k, nice, targetRuns                  int
	serial                                  bool
	serialPats, markers                     []string
	gateCmd, out                            string
	maxWall                                 time.Duration
	boundTarget                             float64
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func splitList(s string) []string {
	var r []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			r = append(r, x)
		}
	}
	return r
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("starve-replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c config
	var serialPats, markers string
	fs.StringVar(&c.pkg, "pkg", ".", "directory of the test package")
	fs.StringVar(&c.fn, "func", "", "fuzz/test function name (required)")
	fs.StringVar(&c.input, "input", "", "one input: the subtest name, run as -run '^Fn$/^input$'")
	fs.StringVar(&c.inputFile, "input-file", "", "file of that input, only hashed (sha256) for the record")
	fs.StringVar(&c.failureClass, "failure-class", "", "label for the record (free text is refused beyond a safe alphabet)")
	fs.IntVar(&c.p, "p", 0, fmt.Sprintf("copies (default 2x logical CPUs, 4 when serial; at most %d)", maxP))
	fs.IntVar(&c.k, "count", 0, fmt.Sprintf("-test.count per copy (default ceil(target-runs/p); at most %d)", maxK))
	fs.IntVar(&c.targetRuns, "target-runs", 300, "runs wanted per function (contract: 300, bound 1%)")
	fs.IntVar(&c.nice, "nice", 19, "nice value of each copy (0..19)")
	fs.BoolVar(&c.serial, "serial", false, "run one copy at a time (stateful backend)")
	fs.StringVar(&serialPats, "serial-patterns", strings.Join(defaultSerial, ","), "comma list; a package path containing one forces --serial; empty disables")
	fs.StringVar(&markers, "serial-markers", strings.Join(defaultMarkers, ","), "comma list; a .go file in the package containing one forces --serial; empty disables")
	fs.StringVar(&c.gateCmd, "gate-cmd", "", "command that must print GATE=ALLOW as its last line (sh -c); anything else denies")
	fs.DurationVar(&c.maxWall, "max-wall", time.Hour, fmt.Sprintf("total wall time cap (at most %s)", maxWallHard))
	fs.Float64Var(&c.boundTarget, "bound-target", 0.01, "rate the 3/n bound should reach")
	fs.StringVar(&c.out, "out", "", "write the JSON record here (default stdout); never overwrites")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c.serialPats, c.markers = splitList(serialPats), splitList(markers)
	if msg := c.validate(); msg != "" {
		fmt.Fprintln(stderr, "starve-replay:", msg)
		return 2
	}
	absPkg, err := filepath.Abs(c.pkg)
	if err != nil {
		fmt.Fprintln(stderr, "starve-replay:", err)
		return 2
	}
	c.pkg = absPkg
	reason := ""
	if c.serial {
		reason = "--serial"
	} else if r := serialReason(c.pkg, c.serialPats, c.markers); r != "" {
		c.serial, reason = true, r
	}
	if c.p == 0 {
		c.p = 2 * runtime.NumCPU()
		if c.serial {
			c.p = 4
		}
	}
	if c.p > maxP {
		c.p = maxP // only the derived default can exceed; an explicit flag was refused by validate
	}
	if c.k == 0 {
		c.k = (c.targetRuns + c.p - 1) / c.p
		if c.k < 1 {
			c.k = 1
		}
		if c.k > maxK {
			fmt.Fprintf(stderr, "starve-replay: target-runs %d needs count %d with p=%d (> cap %d); raise --p\n", c.targetRuns, c.k, c.p, maxK)
			return 2
		}
	}

	if c.gateCmd != "" {
		if ok, why := gateAllows(c.gateCmd, 60*time.Second); !ok {
			fmt.Fprintln(stderr, "starve-replay: gate denies:", why)
			return 3
		}
	}

	rec, code := execute(&c, reason, stderr)
	if code == 3 || rec == nil {
		return code
	}
	b, _ := json.MarshalIndent(rec, "", "  ")
	b = append(b, '\n')
	if c.out == "" {
		stdout.Write(b)
	} else {
		f, err := os.OpenFile(c.out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			fmt.Fprintln(stderr, "starve-replay:", err)
			return 1
		}
		f.Write(b)
		f.Close()
	}
	fmt.Fprintf(stderr, "%s: runs=%d fails=%d wall=%.1fs s/run(throughput)=%.3f\n%s\n", rec.Function, rec.Runs, rec.Fails, rec.WallS, rec.SecondsPerRunThroughput, rec.Bound.Line)
	return code
}

func (c *config) validate() string {
	switch {
	case !identRE.MatchString(c.fn):
		return "--func is required and must be a Go identifier"
	case c.input != "" && !classRE.MatchString(strings.NewReplacer("#", "-", "/", "-").Replace(c.input)):
		return "--input must be a short name (A-Za-z0-9 _.:#/-); never pass input bytes"
	case c.failureClass != "" && !classRE.MatchString(c.failureClass):
		return "--failure-class outside the safe alphabet"
	case c.p < 0 || c.p > maxP:
		return fmt.Sprintf("--p must be 0..%d", maxP)
	case c.k < 0 || c.k > maxK:
		return fmt.Sprintf("--count must be 0..%d", maxK)
	case c.targetRuns < 1:
		return "--target-runs must be >= 1"
	case c.nice < 0 || c.nice > 19:
		return "--nice must be 0..19"
	case c.maxWall <= 0 || c.maxWall > maxWallHard:
		return fmt.Sprintf("--max-wall must be in (0, %s]", maxWallHard)
	case c.boundTarget <= 0 || c.boundTarget >= 1:
		return "--bound-target must be in (0,1)"
	}
	return ""
}

// serialReason says why the package must run one copy at a time ("" if free).
func serialReason(pkgDir string, pats, markers []string) string {
	low := strings.ToLower(pkgDir)
	for _, p := range pats {
		if strings.Contains(low, strings.ToLower(p)) {
			return "package path matches pattern " + p
		}
	}
	if len(markers) == 0 {
		return ""
	}
	ents, _ := os.ReadDir(pkgDir)
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(pkgDir, e.Name()))
		if err != nil {
			continue
		}
		for _, m := range markers {
			if strings.Contains(string(b), m) {
				return "a .go file mentions " + m
			}
		}
	}
	return ""
}

func commitOf(dir string) string {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	sha := strings.TrimSpace(string(out))
	st, err := exec.Command("git", "-C", dir, "status", "--porcelain", "--untracked-files=no").Output()
	if err == nil && len(strings.TrimSpace(string(st))) > 0 {
		sha += "-dirty"
	}
	return sha
}

func execute(c *config, serialWhy string, stderr io.Writer) (*Record, int) {
	start := time.Now()
	rec := &Record{
		Schema:   "repro-record/1 (structure of contract section 3; engine/repro not on main, see README)",
		Function: c.fn, Package: filepath.Base(c.pkg), FailureClass: c.failureClass, Mode: "starved",
		Commit: commitOf(c.pkg), Date: start.UTC().Format("2006-01-02T15:04:05.000Z"), Arch: runtime.GOARCH,
		Machine: Machine{OS: runtime.GOOS, Arch: runtime.GOARCH, Cores: runtime.NumCPU(), GoVersion: runtime.Version()},
	}
	if c.input != "" {
		ref := &InputRef{Name: c.input, SHA256Of: "name"}
		sum := fullSHA([]byte(c.input))
		if c.inputFile != "" {
			if b, err := os.ReadFile(c.inputFile); err == nil {
				sum, ref.SHA256Of = fullSHA(b), "file"
			}
		}
		ref.SHA256 = sum
		rec.Input = ref
	}
	rec.Params = Params{P: c.p, K: c.k, Nice: c.nice, TestCPU: 1, Serial: c.serial, SerialReason: serialWhy,
		TargetRuns: c.targetRuns, MaxWallS: c.maxWall.Seconds(),
		Limits: []string{
			"one machine and one architecture per record; nice-based starvation not compared with a cgroup quota",
			"whether -test.cpu 1 or the copy count is the dominant factor is not measured",
		}}
	if c.serial {
		rec.Params.Limits = append(rec.Params.Limits, "stateful backend: copies run one at a time, so contention between processes is NOT exercised; Postgres-backed targets are only partly covered")
	}

	tmp, err := os.MkdirTemp(os.Getenv("TMPDIR"), "starve-")
	if err != nil {
		fmt.Fprintln(stderr, "starve-replay:", err)
		return nil, 1
	}
	defer os.RemoveAll(tmp)
	bin := filepath.Join(tmp, "pkg.test")
	build := exec.Command("go", "test", "-c", "-o", bin, ".")
	build.Dir = c.pkg
	if out, err := build.CombinedOutput(); err != nil {
		_ = out // compiler output may quote source; not recorded
		fmt.Fprintln(stderr, "starve-replay: go test -c failed (output not recorded)")
		return nil, 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), c.maxWall)
	defer cancel()
	pattern := "^" + regexp.QuoteMeta(c.fn) + "$"
	if c.input != "" {
		pattern += "/^" + regexp.QuoteMeta(goTestName(c.input)) + "$"
	}
	targs := []string{"-test.cpu=1", "-test.run=" + pattern, fmt.Sprintf("-test.count=%d", c.k), "-test.v"}

	copies := make([]Copy, c.p)
	var cur, maxc int32
	var gateDenied int32
	runCopy := func(i int) {
		copies[i] = Copy{Index: i, Status: "not-started"}
		if ctx.Err() != nil {
			return
		}
		if c.gateCmd != "" {
			if ok, _ := gateAllows(c.gateCmd, 60*time.Second); !ok {
				copies[i].Status = "gate-denied"
				atomic.StoreInt32(&gateDenied, 1)
				return
			}
		}
		n := atomic.AddInt32(&cur, 1)
		for {
			m := atomic.LoadInt32(&maxc)
			if n <= m || atomic.CompareAndSwapInt32(&maxc, m, n) {
				break
			}
		}
		copies[i] = runOne(ctx, bin, c, targs, i)
		atomic.AddInt32(&cur, -1)
	}
	if c.serial {
		for i := 0; i < c.p; i++ {
			runCopy(i)
			if atomic.LoadInt32(&gateDenied) == 1 {
				for j := i + 1; j < c.p; j++ {
					copies[j] = Copy{Index: j, Status: "not-started"}
				}
				break
			}
		}
	} else {
		var wg sync.WaitGroup
		for i := 0; i < c.p; i++ {
			wg.Add(1)
			go func(i int) { defer wg.Done(); runCopy(i) }(i)
		}
		wg.Wait()
	}
	rec.Copies = copies
	rec.Params.MaxConc = int(maxc)
	rec.WallS = round3(time.Since(start).Seconds())

	var meanSum float64
	var meanN int
	for _, cp := range copies {
		rec.Runs += cp.Runs
		rec.Fails += cp.Fails
		if cp.Runs > 0 {
			meanSum += cp.WallS / float64(cp.Runs)
			meanN++
		}
		switch cp.Status {
		case "ok", "failures", "exit-without-fail-line":
		default:
			rec.Incomplete = true
		}
	}
	if rec.Runs+rec.Fails > 0 && rec.Runs == 0 { // fails seen but no run counted: treat as incomplete
		rec.Incomplete = true
	}
	if meanN > 0 {
		rec.SecondsPerRunMean = round3(meanSum / float64(meanN))
	}
	if rec.Runs > 0 {
		rec.SecondsPerRunThroughput = round3(rec.WallS / float64(rec.Runs))
	}
	rec.Bound = computeBound(rec.Runs, rec.Fails, c.boundTarget)
	if rec.Runs < c.targetRuns {
		rec.Bound.Line += fmt.Sprintf("; runs %d < target-runs %d", rec.Runs, c.targetRuns)
	}
	switch {
	case rec.Runs == 0:
		rec.Derived = "no run was counted: nothing can be said (vacuous or not started)"
	case rec.Fails == 0:
		rec.Derived = fmt.Sprintf("not reproduced in starved (%d runs, bound %s)", rec.Runs, pct(3/float64(rec.Runs)))
	default:
		rec.Derived = fmt.Sprintf("failed in starved: %d of %d runs; load-dependent vs transient needs a cold-input record of the same input", rec.Fails, rec.Runs)
	}
	if atomic.LoadInt32(&gateDenied) == 1 {
		return rec, 3
	}
	if rec.Incomplete {
		return rec, 4
	}
	return rec, 0
}

func round3(f float64) float64 { return float64(int64(f*1000+0.5)) / 1000 }

func runOne(ctx context.Context, bin string, c *config, targs []string, i int) Copy {
	cp := Copy{Index: i}
	args := append([]string{"-n", fmt.Sprint(c.nice), bin}, targs...)
	cmd := exec.CommandContext(ctx, "nice", args...)
	cmd.Dir = c.pkg
	pr, pw, err := os.Pipe()
	if err != nil {
		cp.Status = "not-started"
		return cp
	}
	cmd.Stdout, cmd.Stderr = pw, pw
	t0 := time.Now()
	if err := cmd.Start(); err != nil {
		pw.Close()
		pr.Close()
		cp.Status = "not-started"
		return cp
	}
	pw.Close()
	done := make(chan Parsed, 1)
	go func() { done <- parseOutput(pr, c.fn, c.input); pr.Close() }()
	werr := cmd.Wait()
	p := <-done
	cp.WallS = round3(time.Since(t0).Seconds())
	cp.Runs, cp.Fails, cp.Failures = p.Runs, p.Fails, p.Failures
	if ee, ok := werr.(*exec.ExitError); ok {
		cp.ExitCode = ee.ExitCode()
	} else if werr != nil {
		cp.ExitCode = -1
	}
	switch {
	case ctx.Err() != nil:
		cp.Status = "killed-wall-cap"
	case cp.Runs == 0:
		cp.Status = "vacuous" // the subtest/function never ran: not a pass
	case cp.ExitCode != 0 && cp.Fails == 0:
		cp.Fails = 1 // crashed (panic, timeout, os.Exit): the run in flight failed
		cp.Status = "exit-without-fail-line"
	case cp.Fails > 0:
		cp.Status = "failures"
	default:
		cp.Status = "ok"
	}
	return cp
}
