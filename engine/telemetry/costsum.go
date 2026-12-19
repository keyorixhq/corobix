package telemetry

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Unrecorded stands where a number was never written down. It is not zero.
const Unrecorded = "unrecorded"

// RunCost is the cost of one recorded run, as far as it is known. A nil field is
// a value nobody recorded.
type RunCost struct {
	ID       string // path of the run directory below the records directory, with "/"
	Campaign string // the directory above "telemetry" ($MD_RUN), or ""
	Target   string // the one id the run started events for, "" when none or several
	Step     string // the directory name without its trailing -HHMMSS

	Hours, ServerEUR, ModelUSD, TriageMin *float64
	TokensIn, TokensOut                   *int64
}

var stepTimeRE = regexp.MustCompile(`-\d{6}$`)

// FindRuns lists the run directories (those with a manifest.json or cost.json)
// below root, in path order, with the cost known for each. Problems with single
// runs are returned in notes, not as an error.
func FindRuns(root string) (runs []RunCost, notes []string, err error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, nil, err
	}
	if st, err := os.Stat(abs); err != nil {
		return nil, nil, err
	} else if !st.IsDir() {
		return nil, nil, fmt.Errorf("%s is not a directory", root)
	}
	err = filepath.WalkDir(abs, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			notes = append(notes, "cannot read "+filepath.ToSlash(p)+": "+werr.Error())
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		hasM, hasC := exists(filepath.Join(p, ManifestFile)), exists(filepath.Join(p, CostFile))
		if !hasM && !hasC {
			return nil
		}
		rel, rerr := filepath.Rel(abs, p)
		if rerr != nil {
			return nil
		}
		r, rnotes := loadRun(p, filepath.ToSlash(rel))
		runs = append(runs, r)
		notes = append(notes, rnotes...)
		return fs.SkipDir
	})
	slices.SortFunc(runs, func(a, b RunCost) int { return strings.Compare(a.ID, b.ID) })
	return runs, notes, err
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// loadRun merges what the run says: cost.json first, then what the manifest allows
// (hours from its start and end; money only from a price that was given).
func loadRun(dir, id string) (RunCost, []string) {
	r := RunCost{ID: id, Step: stepTimeRE.ReplaceAllString(filepath.Base(dir), "")}
	if parts := strings.Split(filepath.ToSlash(dir), "/"); len(parts) >= 3 && parts[len(parts)-2] == "telemetry" {
		r.Campaign = parts[len(parts)-3]
	}
	var notes []string
	c, _, cerr := ReadCost(dir)
	if cerr != nil {
		notes = append(notes, id+": cost.json is not valid and was not used")
		c = Cost{}
	}
	r.Hours, r.ServerEUR, r.ModelUSD, r.TriageMin = c.Hours, c.ServerEUR, c.ModelUSDEquiv, c.TriageMinutes
	r.TokensIn, r.TokensOut = c.TokensIn, c.TokensOut

	m, merr := readManifest(dir)
	switch {
	case merr == nil:
		if h, ok := m.WallHours(); ok && r.Hours == nil {
			r.Hours = &h
		}
		if r.ServerEUR == nil && r.Hours != nil {
			switch {
			case c.ServerEURPerHour != nil:
				v := *r.Hours * *c.ServerEURPerHour
				r.ServerEUR = &v
			case m.PricePerHour != nil:
				v := *r.Hours * *m.PricePerHour
				r.ServerEUR = &v
			}
		}
	case !errors.Is(merr, fs.ErrNotExist):
		notes = append(notes, id+": manifest.json is not valid and was not used")
	}
	// The target is the one id the run started events for.
	events, _, _, _ := readLines(dir, EventsFile, checkEvent)
	ids := map[string]bool{}
	for _, e := range events {
		if e.Event == Start {
			ids[e.ID] = true
		}
	}
	if len(ids) == 1 {
		for k := range ids {
			r.Target = k
		}
	}
	return r, notes
}

// Total is a sum of the values that were recorded. N of Of runs had one; with N
// below Of the sum is a lower bound, and with N of 0 there is no sum at all.
type Total struct {
	Sum  float64
	N    int
	Of   int
	Ints bool // print as a whole number
}

func (t *Total) add(p *float64) {
	t.Of++
	if p != nil {
		t.Sum += *p
		t.N++
	}
}

func (t *Total) addInt(p *int64) {
	t.Ints = true
	if p == nil {
		t.add(nil)
		return
	}
	v := float64(*p)
	t.add(&v)
}

// String is "unrecorded", the sum, or the sum with "(N of M runs)" when only some runs have it.
func (t Total) String() string {
	if t.N == 0 {
		return Unrecorded
	}
	s := fmt.Sprintf("%.2f", t.Sum)
	if t.Ints {
		s = fmt.Sprintf("%.0f", t.Sum)
	}
	if t.N < t.Of {
		s += fmt.Sprintf(" (%d of %d runs, lower bound)", t.N, t.Of)
	}
	return s
}

// Row is the totals of a group of runs.
type Row struct {
	Key                                   string
	Runs                                  int
	Hours, ServerEUR, ModelUSD, TriageMin Total
	TokensIn, TokensOut                   Total
}

func sumRuns(key string, runs []RunCost) Row {
	row := Row{Key: key, Runs: len(runs)}
	for _, r := range runs {
		row.Hours.add(r.Hours)
		row.ServerEUR.add(r.ServerEUR)
		row.ModelUSD.add(r.ModelUSD)
		row.TriageMin.add(r.TriageMin)
		row.TokensIn.addInt(r.TokensIn)
		row.TokensOut.addInt(r.TokensOut)
	}
	return row
}

func group(runs []RunCost, key func(RunCost) string) []Row {
	by := map[string][]RunCost{}
	for _, r := range runs {
		k := key(r)
		if k == "" {
			k = Unrecorded
		}
		by[k] = append(by[k], r)
	}
	keys := make([]string, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	rows := make([]Row, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, sumRuns(k, by[k]))
	}
	return rows
}

func writeTable(w io.Writer, title string, rows []Row) {
	fmt.Fprintf(w, "\n## %s\n\n", title)
	fmt.Fprintln(w, "| "+strings.ToLower(title[len("By "):])+" | runs | hours | server EUR | model USD-equiv | tokens in | tokens out | triage min |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|")
	for _, r := range rows {
		fmt.Fprintf(w, "| %s | %d | %s | %s | %s | %s | %s | %s |\n", r.Key, r.Runs,
			r.Hours, r.ServerEUR, r.ModelUSD, r.TokensIn, r.TokensOut, r.TriageMin)
	}
}

// Registry is what the cost summary needs from the findings directory: the ids
// and dispositions of KFZ-*.json, nothing else of them is read into memory.
type Registry map[string]string // KFZ id -> disposition

// ReadRegistry reads the id and disposition of every KFZ-*.json in dir.
func ReadRegistry(dir string) (Registry, []string, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "KFZ-*.json"))
	if err != nil {
		return nil, nil, err
	}
	if len(paths) == 0 {
		return nil, nil, fmt.Errorf("no KFZ-*.json in %s", dir)
	}
	reg, skipped := Registry{}, []string(nil)
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, nil, err
		}
		var f struct {
			ID          string `json:"id"`
			Disposition string `json:"disposition"`
		}
		if err := json.Unmarshal(b, &f); err != nil || f.ID == "" {
			skipped = append(skipped, filepath.Base(p)+": no id, skipped")
			continue
		}
		reg[f.ID] = f.Disposition
	}
	return reg, skipped, nil
}

// MapRow is one line of the mapping file: a run and the defect it found.
type MapRow struct {
	Line   int
	Run    string
	Defect string
}

// ReadMapping reads a TSV of `run id<TAB>KFZ id`; '#' lines and empty lines are ignored.
func ReadMapping(path string) ([]MapRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var rows []MapRow
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != 2 || strings.TrimSpace(cols[0]) == "" || strings.TrimSpace(cols[1]) == "" {
			return nil, fmt.Errorf("%s line %d: want `run id<TAB>KFZ id`", path, n)
		}
		rows = append(rows, MapRow{Line: n, Run: strings.TrimSpace(cols[0]), Defect: strings.TrimSpace(cols[1])})
	}
	return rows, sc.Err()
}

// ResolveRun finds the run an id names: its path below the records directory, or
// its directory name when only one run has that name.
func ResolveRun(runs []RunCost, id string) (int, error) {
	id = strings.Trim(filepath.ToSlash(id), "/")
	var hits []int
	for i, r := range runs {
		if r.ID == id {
			return i, nil
		}
		if r.ID[strings.LastIndex(r.ID, "/")+1:] == id {
			hits = append(hits, i)
		}
	}
	switch len(hits) {
	case 0:
		return 0, fmt.Errorf("no run %q", id)
	case 1:
		return hits[0], nil
	}
	return 0, fmt.Errorf("run name %q is ambiguous (%d runs); use the path below the records directory", id, len(hits))
}

// Summarize writes the cost per campaign, target and step of the runs below
// recordsDir. With a registry and a mapping it also writes the cost per credited
// defect and the formula. A value nobody recorded is "unrecorded", never zero.
func Summarize(out io.Writer, recordsDir string, reg Registry, mapping []MapRow) error {
	runs, notes, err := FindRuns(recordsDir)
	if err != nil {
		return err
	}
	if len(runs) == 0 {
		return fmt.Errorf("no run directory (manifest.json or cost.json) below %s", recordsDir)
	}
	var w strings.Builder
	w.WriteString("# Cost summary\n\n")
	fmt.Fprintf(&w, "%d runs. Server money is EUR, model money is USD at API list price; they are never added.\n", len(runs))
	w.WriteString("`unrecorded` means nobody wrote the number down; it is not zero. A sum marked \"lower bound\" misses some runs.\n")
	total := sumRuns("all", runs)
	writeTable(&w, "By campaign", group(runs, func(r RunCost) string { return r.Campaign }))
	writeTable(&w, "By target", group(runs, func(r RunCost) string { return r.Target }))
	writeTable(&w, "By step", group(runs, func(r RunCost) string { return r.Step }))
	writeTable(&w, "By total", []Row{total})

	if reg != nil {
		defectSection(&w, runs, total, reg, mapping)
	}
	if len(notes) > 0 {
		w.WriteString("\n## Notes\n\n")
		for _, n := range notes {
			fmt.Fprintf(&w, "- %s\n", plain(n))
		}
	}
	_, err = io.WriteString(out, w.String())
	return err
}

// defectSection is the cost per credited defect. A defect is credited when the
// registry holds it with disposition "active" and the mapping names a run for it.
func defectSection(w *strings.Builder, runs []RunCost, all Row, reg Registry, mapping []MapRow) {
	w.WriteString("\n## Cost per credited defect\n\n")
	credited := map[string][]int{} // KFZ id -> runs
	var problems []string
	for _, m := range mapping {
		i, err := ResolveRun(runs, m.Run)
		if err != nil {
			problems = append(problems, fmt.Sprintf("mapping line %d: %v", m.Line, err))
			continue
		}
		disp, ok := reg[m.Defect]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("mapping line %d: %s is not in the registry, not credited", m.Line, plain(m.Defect)))
		case disp != "active":
			problems = append(problems, fmt.Sprintf("mapping line %d: %s has disposition %q, not credited", m.Line, plain(m.Defect), plain(disp)))
		default:
			if !slices.Contains(credited[m.Defect], i) {
				credited[m.Defect] = append(credited[m.Defect], i)
			}
		}
	}
	d := len(credited)
	ids := make([]string, 0, d)
	var attributed []RunCost
	seen := map[int]bool{}
	for id, rs := range credited {
		ids = append(ids, id)
		for _, i := range rs {
			if !seen[i] {
				seen[i] = true
				attributed = append(attributed, runs[i])
			}
		}
	}
	slices.Sort(ids)
	if d == 0 {
		w.WriteString("No credited defect: the mapping names no run for a registry defect with disposition `active`. No cost per defect can be given.\n")
	} else {
		fmt.Fprintf(w, "Credited defects D = %d (%s).\n\n", d, strings.Join(ids, ", "))
		w.WriteString("Formula, one line per currency, never added together:\n\n")
		w.WriteString("    cost per defect = sum of the column over the runs / D\n\n")
		w.WriteString("- all-in: every run below the records directory counts, the dry ones too (the price of a defect)\n")
		w.WriteString("- attributed: only the runs the mapping ties to a credited defect (a lower bound of the price)\n\n")
		perDefect(w, "all-in", all.Hours, all.ServerEUR, all.ModelUSD, all.TriageMin, d)
		a := sumRuns("attributed", attributed)
		perDefect(w, "attributed", a.Hours, a.ServerEUR, a.ModelUSD, a.TriageMin, d)
		w.WriteString("\nTokens only is a lower bound: server hours and triage minutes are separate columns.\n")
	}
	if len(problems) > 0 {
		w.WriteString("\nMapping problems:\n\n")
		for _, p := range problems {
			fmt.Fprintf(w, "- %s\n", p)
		}
	}
}

func perDefect(w *strings.Builder, label string, hours, server, model, triage Total, d int) {
	fmt.Fprintf(w, "%s:\n\n", label)
	for _, c := range []struct {
		name, unit string
		t          Total
	}{{"server", "EUR", server}, {"model", "USD-equiv", model}, {"triage", "min", triage}, {"hours", "h", hours}} {
		if c.t.N == 0 {
			fmt.Fprintf(w, "- %s: %s\n", c.name, Unrecorded)
			continue
		}
		per := c.t.Sum / float64(d)
		bound := ""
		if c.t.N < c.t.Of {
			bound = fmt.Sprintf(", lower bound, %d of %d runs recorded", c.t.N, c.t.Of)
		}
		fmt.Fprintf(w, "- %s: %.2f / %d = %.2f %s per defect%s\n", c.name, c.t.Sum, d, round2(per), c.unit, bound)
	}
	w.WriteString("\n")
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }
