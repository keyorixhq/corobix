package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"text/tabwriter"

	"github.com/keyorixhq/corobix/engine/entries"
)

type entryRow struct {
	ID         string        `json:"id"`
	Kind       entries.Kind  `json:"kind"`
	Needs      entries.Needs `json:"needs"`
	Heavy      bool          `json:"heavy"`
	KnownBlind bool          `json:"known_blind"`
}

type entriesOut struct {
	Total      int                   `json:"total"`
	ByKind     map[entries.Kind]int  `json:"by_kind"`
	ByNeeds    map[entries.Needs]int `json:"by_needs"`
	Heavy      int                   `json:"heavy"`
	KnownBlind int                   `json:"known_blind"`
	Entries    []entryRow            `json:"entries"`
	Warnings   []entries.Warning     `json:"warnings"`
}

// cmdEntries counts and lists keyorix oracle-health entries. It reads the files
// and nothing else: nothing an entry names is run.
func cmdEntries(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("entries", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "an oracle-health entries.d directory (read only, nothing in it is run)")
	asJSON := fs.Bool("json", false, "machine-readable output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: crbx-fz entries --dir DIR [--json]")
		return 2
	}
	es, warns, err := entries.LoadDir(*dir)
	for _, w := range warns {
		fmt.Fprintf(stderr, "crbx-fz entries: warning: %s\n", w)
	}
	if err != nil {
		var broken entries.Errors
		if !errors.As(err, &broken) {
			fmt.Fprintln(stderr, "crbx-fz entries:", err)
			return 2
		}
		for _, e := range broken {
			fmt.Fprintf(stderr, "crbx-fz entries: %s\n", e)
		}
		fmt.Fprintf(stderr, "crbx-fz entries: %d error(s) in %s, nothing listed\n", len(broken), printable(filepath.Clean(*dir)))
		return 2
	}

	out := entriesOut{
		Total:    len(es),
		ByKind:   map[entries.Kind]int{entries.KindPlant: 0, entries.KindSelftest: 0},
		ByNeeds:  map[entries.Needs]int{entries.NeedsNone: 0, entries.NeedsPG: 0, entries.NeedsPGSuperuser: 0},
		Entries:  []entryRow{},
		Warnings: append([]entries.Warning{}, warns...),
	}
	for _, e := range es {
		out.ByKind[e.Kind]++
		out.ByNeeds[e.Needs]++
		if e.Heavy {
			out.Heavy++
		}
		if e.KnownBlind != "" {
			out.KnownBlind++
		}
		out.Entries = append(out.Entries, entryRow{e.ID, e.Kind, e.Needs, e.Heavy, e.KnownBlind != ""})
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintln(stderr, "crbx-fz entries:", err)
			return 2
		}
		return 0
	}
	fmt.Fprintf(stdout, "%d entries\n", out.Total)
	fmt.Fprintf(stdout, "kind:        plant %d, selftest %d\n", out.ByKind[entries.KindPlant], out.ByKind[entries.KindSelftest])
	fmt.Fprintf(stdout, "needs:       none %d, pg %d, pg-superuser %d\n",
		out.ByNeeds[entries.NeedsNone], out.ByNeeds[entries.NeedsPG], out.ByNeeds[entries.NeedsPGSuperuser])
	fmt.Fprintf(stdout, "heavy:       %d\n", out.Heavy)
	fmt.Fprintf(stdout, "known-blind: %d\n\n", out.KnownBlind)
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tKIND\tNEEDS\tHEAVY")
	for _, r := range out.Entries {
		heavy := "no"
		if r.Heavy {
			heavy = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", printable(r.ID), r.Kind, r.Needs, heavy)
	}
	if err := tw.Flush(); err != nil {
		fmt.Fprintln(stderr, "crbx-fz entries:", err)
		return 2
	}
	return 0
}
