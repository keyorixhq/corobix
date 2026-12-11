package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/keyorixhq/corobix/engine/sast"
)

// Verdicts of the model.
const (
	Keep   = "keep"
	Drop   = "drop"
	Unsure = "unsure"
)

const (
	maxReason   = 1000
	maxNote     = 300
	maxPathStep = 50
)

// Step is one line of the data path.
type Step struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Note string `json:"note"`
}

// Cand is a candidate of `crbx-fz sast ingest` plus the review fields.
type Cand struct {
	sast.Candidate
	Verdict  string `json:"verdict,omitempty"`
	Reason   string `json:"reason,omitempty"`
	DataPath []Step `json:"data_path,omitempty"`
	// Rejected is set when the reply was refused; the verdict is then unsure.
	Rejected string `json:"reply_rejected,omitempty"`
}

type rawReply struct {
	Verdict  *string  `json:"verdict"`
	Reason   *string  `json:"reason"`
	DataPath *[]*Step `json:"data_path"`
}

// ParseReply checks the model reply against the schema and the module. Any
// failure returns an error; the caller turns that into `unsure`, never `drop`.
// The text is only decoded as JSON: nothing in it is executed or expanded.
func ParseReply(raw []byte, root string) (verdict, reason string, path []Step, err error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var r rawReply
	if e := dec.Decode(&r); e != nil {
		return "", "", nil, fmt.Errorf("not valid JSON of the reply shape: %v", e)
	}
	if _, e := dec.Token(); e != io.EOF {
		return "", "", nil, fmt.Errorf("data after the JSON object")
	}
	if r.Verdict == nil || r.Reason == nil || r.DataPath == nil {
		return "", "", nil, fmt.Errorf("missing verdict, reason or data_path")
	}
	switch *r.Verdict {
	case Keep, Drop, Unsure:
	default:
		return "", "", nil, fmt.Errorf("verdict outside keep|drop|unsure")
	}
	if len(*r.DataPath) > maxPathStep {
		return "", "", nil, fmt.Errorf("data_path longer than %d steps", maxPathStep)
	}
	lineCount := map[string]int{}
	for i, s := range *r.DataPath {
		if s == nil {
			return "", "", nil, fmt.Errorf("data_path step %d is null", i)
		}
		if !filepath.IsLocal(filepath.FromSlash(s.File)) || strings.Contains(s.File, `\`) {
			return "", "", nil, fmt.Errorf("data_path step %d: file is outside the module", i)
		}
		n, ok := lineCount[s.File]
		if !ok {
			ls, e := readLines(root, s.File)
			if e != nil {
				return "", "", nil, fmt.Errorf("data_path step %d: file is outside the module or unreadable", i)
			}
			n = len(ls)
			lineCount[s.File] = n
		}
		if s.Line < 1 || s.Line > n {
			return "", "", nil, fmt.Errorf("data_path step %d: line does not exist", i)
		}
		s.Note = clip(s.Note, maxNote)
		path = append(path, *s)
	}
	return *r.Verdict, clip(*r.Reason, maxReason), path, nil
}

// clip bounds the model's text and drops control characters and invalid UTF-8.
func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > n {
		s = s[:n]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}
