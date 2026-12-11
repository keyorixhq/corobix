package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/keyorixhq/corobix/engine/health"
)

// printMetrics is what --metrics adds after the usual report: one line per changed
// copy and the totals.
func printMetrics(w io.Writer, r health.Report) {
	if len(r.Results) == 0 {
		return
	}
	fmt.Fprintln(w, "metrics per changed copy:")
	for _, o := range r.Results {
		fmt.Fprintf(w, "  %s: %s\n", o.Name(), metricsLine(o))
	}
	if t := r.Totals; t != nil {
		parts := []string{fmt.Sprintf("wall %.1fs", t.WallS)}
		if t.CPUS != nil {
			parts = append(parts, fmt.Sprintf("cpu of the copies %.1fs", *t.CPUS))
		}
		if t.MedianExecsPerSec != nil && t.MinExecsPerSec != nil {
			parts = append(parts, fmt.Sprintf("execs/s median %.0f, min %d", *t.MedianExecsPerSec, *t.MinExecsPerSec))
		}
		fmt.Fprintf(w, "totals: %s\n", strings.Join(parts, ", "))
	}
	if r.ResourceNote != "" {
		fmt.Fprintln(w, r.ResourceNote)
	}
}

// metricsLine leaves out what the run did not say.
func metricsLine(o health.Outcome) string {
	verdict := o.Verdict
	if k := o.Elapsed; k != nil {
		if k.Seed {
			verdict += " at seed"
		} else {
			verdict += fmt.Sprintf(" at %.0fs", k.Seconds)
		}
	}
	parts := []string{verdict}
	if o.Execs != nil && o.ExecsPerSec != nil {
		parts = append(parts, fmt.Sprintf("execs %d (%d/s)", *o.Execs, *o.ExecsPerSec))
	}
	if o.NewInteresting != nil {
		parts = append(parts, fmt.Sprintf("new %d", *o.NewInteresting))
	}
	parts = append(parts, fmt.Sprintf("wall %.1fs", o.WallS))
	if o.CPUS != nil {
		parts = append(parts, fmt.Sprintf("cpu %.1fs", *o.CPUS))
	}
	if o.PeakRSSBytes != nil {
		parts = append(parts, fmt.Sprintf("peak rss %d MiB", *o.PeakRSSBytes>>20))
	}
	return strings.Join(parts, ", ")
}
