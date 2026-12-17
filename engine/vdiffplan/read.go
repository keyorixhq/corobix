package vdiffplan

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// ReadPlan reads a plan written by `crbx-fz vdiff-plan`, JSON or TSV (told
// apart by the first byte). A TSV plan has the columns of WriteTSV; run_id is
// optional, and Resolved is true exactly when the column is there.
func ReadPlan(r io.Reader) (Plan, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return Plan{}, err
	}
	if t := bytes.TrimLeft(b, " \t\r\n"); len(t) > 0 && t[0] == '{' {
		var p Plan
		if err := json.Unmarshal(t, &p); err != nil {
			return Plan{}, fmt.Errorf("plan is not valid JSON: %w", err)
		}
		return p, nil
	}
	p := Plan{Rows: []Row{}, Skipped: []Skip{}, Lead: Lead}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for n := 1; sc.Scan(); n++ {
		l := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(l) == "" {
			continue
		}
		f := strings.Split(l, "\t")
		if n == 1 {
			if len(f) < 6 || f[0] != "target" || f[5] != "input_files" {
				return Plan{}, fmt.Errorf("plan: line 1 is not the header of a vdiff-plan TSV")
			}
			p.Resolved = len(f) >= 7 && f[6] == "run_id"
			continue
		}
		if len(f) < 6 {
			return Plan{}, fmt.Errorf("plan: line %d has %d columns, want at least 6", n, len(f))
		}
		files, err := strconv.Atoi(f[5])
		if err != nil {
			return Plan{}, fmt.Errorf("plan: line %d: input_files is not a number", n)
		}
		row := Row{Target: f[0], Library: f[1], Pinned: f[2], Newer: f[3], KeptInputs: f[4], InputFiles: files}
		if p.Resolved && len(f) >= 7 {
			row.RunID = f[6]
		}
		p.Rows = append(p.Rows, row)
	}
	return p, sc.Err()
}
