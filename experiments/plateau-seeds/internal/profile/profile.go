// Package profile parses Go coverage profiles (the `go test -coverprofile`
// / `go tool cover` text format: "mode: set|count|atomic" then
// "file:startLine.startCol,endLine.endCol numStmt count" lines).
package profile

import (
	"bufio"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Block is one coverage block. Columns are the profile's 1-based byte columns;
// the end position is exclusive.
type Block struct {
	File      string
	StartLine int
	StartCol  int
	EndLine   int
	EndCol    int
	NumStmt   int
	Count     int
}

// Key identifies a block independently of its count.
func (b Block) Key() string {
	return fmt.Sprintf("%s:%d.%d,%d.%d", b.File, b.StartLine, b.StartCol, b.EndLine, b.EndCol)
}

// Covered reports whether the block was executed at least once.
func (b Block) Covered() bool { return b.Count > 0 }

// Parse reads a profile. Blocks that appear several times (merged profiles)
// are folded into one with summed counts. The result is sorted by file and
// position so that everything downstream is deterministic.
func Parse(r io.Reader) ([]Block, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	byKey := map[string]*Block{}
	var order []string
	first := true
	for ln := 1; sc.Scan(); ln++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			if !strings.HasPrefix(line, "mode: ") {
				return nil, fmt.Errorf("profile line %d: expected \"mode: ...\" header", ln)
			}
			continue
		}
		b, err := parseLine(line)
		if err != nil {
			return nil, fmt.Errorf("profile line %d: %w", ln, err)
		}
		k := b.Key()
		if prev, ok := byKey[k]; ok {
			prev.Count += b.Count
			continue
		}
		byKey[k] = &b
		order = append(order, k)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if first {
		return nil, fmt.Errorf("profile is empty (no mode line)")
	}
	out := make([]Block, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		if a.StartCol != b.StartCol {
			return a.StartCol < b.StartCol
		}
		if a.EndLine != b.EndLine {
			return a.EndLine < b.EndLine
		}
		return a.EndCol < b.EndCol
	})
	return out, nil
}

func parseLine(line string) (Block, error) {
	colon := strings.LastIndex(line, ":")
	if colon < 0 {
		return Block{}, fmt.Errorf("no ':' in %q", line)
	}
	file, rest := line[:colon], line[colon+1:]
	var b Block
	b.File = file
	// rest = "SL.SC,EL.EC N C"
	n, err := fmt.Sscanf(rest, "%d.%d,%d.%d %d %d", &b.StartLine, &b.StartCol, &b.EndLine, &b.EndCol, &b.NumStmt, &b.Count)
	if err != nil || n != 6 {
		return Block{}, fmt.Errorf("malformed block %q", rest)
	}
	if b.StartLine < 1 || b.StartCol < 1 || b.EndLine < b.StartLine || b.NumStmt < 0 || b.Count < 0 {
		return Block{}, fmt.Errorf("out-of-range block %q", rest)
	}
	return b, nil
}
