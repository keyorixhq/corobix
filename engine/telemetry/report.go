package telemetry

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"
)

// sparkWidth is the most characters the load line has.
const sparkWidth = 60

// Report writes a Markdown summary of the run recorded in dir. A missing file
// means a missing section, said so; lines that are not valid are counted.
func Report(out io.Writer, dir string) error {
	if st, err := os.Stat(dir); err != nil {
		return err
	} else if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	samples, skipS, _, err := readLines(dir, HostFile, checkSample)
	if err != nil {
		return err
	}
	events, skipE, _, err := readLines(dir, EventsFile, checkEvent)
	if err != nil {
		return err
	}
	results, skipR, _, err := readLines(dir, ResultsFile, Result.check)
	if err != nil {
		return err
	}
	m, merr := readManifest(dir)
	var w strings.Builder
	w.WriteString("# Run report\n\n")

	var wall time.Duration
	haveWall := false
	switch {
	case errors.Is(merr, fs.ErrNotExist):
		w.WriteString("No manifest.json.\n")
	case merr != nil:
		w.WriteString("manifest.json is not valid and was not used.\n")
	default:
		fmt.Fprintf(&w, "- command: `%s`\n", plain(strings.Join(m.Command, " ")))
		fmt.Fprintf(&w, "- host: %d cores, %s RAM, %s/%s, %s\n", m.Host.Cores, gib(m.Host.MemTotalBytes),
			plain(m.Host.OS), plain(m.Host.Arch), plain(m.Host.GoVersion))
		fmt.Fprintf(&w, "- engine: %s, commit %s\n", plain(m.Engine.Version), plain(m.Engine.Commit))
		fmt.Fprintf(&w, "- start: %s\n", m.Start)
		if m.End != "" {
			fmt.Fprintf(&w, "- end: %s\n", m.End)
			wall, haveWall = between(m.Start, m.End), true
		} else {
			w.WriteString("- end: not recorded (still running, or the recorder was killed)\n")
		}
		if m.ExitCode != nil {
			fmt.Fprintf(&w, "- exit code: %d\n", *m.ExitCode)
		}
		if m.Sampling.Note != "" {
			fmt.Fprintf(&w, "- sampling: %s\n", plain(m.Sampling.Note))
		}
		if m.EventsRejected > 0 {
			fmt.Fprintf(&w, "- event lines rejected: %d\n", m.EventsRejected)
		}
	}
	// Without an end in the manifest, the span of what was recorded is a lower bound.
	atLeast := ""
	if !haveWall {
		var stamps []string
		if merr == nil {
			stamps = append(stamps, m.Start)
		}
		for _, s := range samples {
			stamps = append(stamps, s.TS)
		}
		for _, e := range events {
			stamps = append(stamps, e.TS)
		}
		if len(stamps) > 1 {
			wall, haveWall, atLeast = between(slices.Min(stamps), slices.Max(stamps)), true, "at least "
		}
	}
	if haveWall {
		fmt.Fprintf(&w, "- wall time: %s%s\n", atLeast, wall.Round(time.Second/10))
		if merr == nil && m.PricePerHour != nil {
			fmt.Fprintf(&w, "- cost: %s%.4f EUR (%.4f EUR per hour)\n", atLeast, wall.Hours()**m.PricePerHour, *m.PricePerHour)
		}
	}

	w.WriteString("\n## Phases\n\n")
	phaseTable(&w, events)
	w.WriteString("\n## Host\n\n")
	var memTotal int64
	if merr == nil {
		memTotal = m.Host.MemTotalBytes
	}
	hostSection(&w, samples, memTotal)
	w.WriteString("\n## Results\n\n")
	resultTable(&w, results)
	if n := skipS + skipE + skipR; n > 0 {
		fmt.Fprintf(&w, "\n%d invalid lines were skipped (host %d, events %d, results %d).\n", n, skipS, skipE, skipR)
	}
	_, err = io.WriteString(out, w.String())
	return err
}

// plain keeps text from a file from becoming Markdown or a terminal sequence.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == '`' || r == '|' {
			return '?'
		}
		return r
	}, s)
}

func between(a, b string) time.Duration {
	ta, _ := time.Parse(timeLayout, a)
	tb, _ := time.Parse(timeLayout, b)
	return max(tb.Sub(ta), 0)
}

func gib(b int64) string {
	if b <= 0 {
		return "unknown"
	}
	return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30))
}

// phaseTable pairs each start with the next end of the same phase and id. The
// durations are summed, so runs in parallel add up to more than the wall time.
func phaseTable(w *strings.Builder, events []Event) {
	type phase struct {
		name       string
		done, open int
		sum, max   time.Duration
	}
	var order []*phase
	byName := map[string]*phase{}
	open := map[[2]string][]string{}
	for _, e := range events {
		if e.Event == Note {
			continue
		}
		p := byName[e.Phase]
		if p == nil {
			p = &phase{name: e.Phase}
			byName[e.Phase] = p
			order = append(order, p)
		}
		key := [2]string{e.Phase, e.ID}
		if e.Event == Start {
			open[key] = append(open[key], e.TS)
			p.open++
		} else if s := open[key]; len(s) > 0 {
			d := between(s[len(s)-1], e.TS)
			open[key] = s[:len(s)-1]
			p.open--
			p.done++
			p.sum += d
			p.max = max(p.max, d)
		}
	}
	if len(order) == 0 {
		w.WriteString("No phases recorded.\n")
		return
	}
	w.WriteString("| phase | finished | total | longest | not finished |\n|---|---|---|---|---|\n")
	for _, p := range order {
		fmt.Fprintf(w, "| %s | %d | %s | %s | %d |\n", p.name, p.done, p.sum.Round(time.Second/10), p.max.Round(time.Second/10), p.open)
	}
}

func hostSection(w *strings.Builder, samples []Sample, memTotal int64) {
	var load, used, avail, busy []float64
	for _, s := range samples {
		if s.Load1 != nil {
			load = append(load, *s.Load1)
		}
		if s.CPUBusy != nil {
			busy = append(busy, *s.CPUBusy*100)
		}
		if s.MemAvailableBytes != nil {
			avail = append(avail, float64(*s.MemAvailableBytes))
			if memTotal > 0 {
				used = append(used, float64(memTotal-*s.MemAvailableBytes))
			}
		}
	}
	if len(samples) == 0 {
		w.WriteString("No host samples.\n")
		return
	}
	fmt.Fprintf(w, "%d samples.\n\n", len(samples))
	if len(busy) > 0 {
		fmt.Fprintf(w, "- CPU busy: mean %.0f%%, peak %.0f%%\n", mean(busy), slices.Max(busy))
	}
	if len(used) > 0 {
		fmt.Fprintf(w, "- memory used: mean %s, peak %s\n", gib(int64(mean(used))), gib(int64(slices.Max(used))))
	} else if len(avail) > 0 {
		fmt.Fprintf(w, "- memory available: mean %s, lowest %s\n", gib(int64(mean(avail))), gib(int64(slices.Min(avail))))
	}
	if len(load) > 0 {
		fmt.Fprintf(w, "- load1: mean %.2f, peak %.2f\n", mean(load), slices.Max(load))
		fmt.Fprintf(w, "\nload1 over time, full height = %.2f:\n\n```\n%s\n```\n", slices.Max(load), sparkline(load, sparkWidth))
	}
}

func mean(v []float64) float64 {
	var sum float64
	for _, x := range v {
		sum += x
	}
	return sum / float64(len(v))
}

// sparkline draws v from zero to its highest value in at most width characters,
// each the mean of an equal share of the samples.
func sparkline(v []float64, width int) string {
	bars := []rune("▁▂▃▄▅▆▇█")
	n := min(len(v), width)
	if n == 0 {
		return ""
	}
	top := slices.Max(v)
	out := make([]rune, n)
	for i := range out {
		part := mean(v[i*len(v)/n : (i+1)*len(v)/n])
		k := 0
		if top > 0 {
			k = int(part/top*float64(len(bars)-1) + 0.5)
		}
		out[i] = bars[min(max(k, 0), len(bars)-1)]
	}
	return string(out)
}

func resultTable(w *strings.Builder, results []Result) {
	if len(results) == 0 {
		w.WriteString("No results recorded.\n")
		return
	}
	counts := map[[2]string]int{}
	for _, r := range results {
		counts[[2]string{r.Kind, r.Outcome}]++
	}
	keys := make([][2]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b [2]string) int { return strings.Compare(a[0]+"\x00"+a[1], b[0]+"\x00"+b[1]) })
	w.WriteString("| kind | outcome | count |\n|---|---|---|\n")
	for _, k := range keys {
		fmt.Fprintf(w, "| %s | %s | %d |\n", k[0], k[1], counts[k])
	}
}
