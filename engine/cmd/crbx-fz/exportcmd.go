package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"

	"github.com/keyorixhq/corobix/engine/features"
)

const exportUsage = "usage: crbx-fz export-features [--format tsv|json] [--defect-id ID] [--manifest FILE] PATH..."

// cmdExportFeatures describes kept crashing inputs without printing them. It
// reads files only: nothing is run and nothing is written next to them.
// Exit 0 rows written, 1 the guard refused the output, 2 usage or read error.
func cmdExportFeatures(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("export-features", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", features.TSV, "tsv or json")
	defect := fs.String("defect-id", "", "defect id of every input the manifest gives none")
	manifest := fs.String("manifest", "", "JSON array of {sha256, defect_id, class, oracle, target, found_at}; a set field replaces what the files say")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 || (*format != features.TSV && *format != features.JSON) {
		fmt.Fprintln(stderr, exportUsage)
		return 2
	}
	opt := features.Options{DefectID: *defect}
	if *manifest != "" {
		m, err := features.ReadManifest(*manifest)
		if err != nil {
			fmt.Fprintln(stderr, "crbx-fz export-features:", err)
			return 2
		}
		opt.Manifest = m
	}
	set, err := features.Collect(fs.Args(), opt)
	if err != nil {
		fmt.Fprintln(stderr, "crbx-fz export-features:", err)
		return 2
	}
	var out bytes.Buffer
	if err := set.Write(&out, *format); err != nil {
		fmt.Fprintln(stderr, "crbx-fz export-features:", err)
		return 1
	}
	if _, err := stdout.Write(out.Bytes()); err != nil {
		fmt.Fprintln(stderr, "crbx-fz export-features:", err)
		return 2
	}
	fmt.Fprintf(stderr, "%d row(s); %d file(s) skipped (not Go corpus files); %d hashed as stored (not a one-value corpus file); %d manifest entr(ies) without an input\n",
		len(set.Rows), set.Skipped, set.WholeFile, set.Unmatched)
	return 0
}
