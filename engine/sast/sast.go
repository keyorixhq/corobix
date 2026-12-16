// Package sast reads the output of static analysis tools (gosec, Semgrep,
// CodeQL: all of them write SARIF 2.1.0) into plain findings, so they can be a
// candidate source for the triage loop and be measured against planted defects.
//
// A finding is data: tool, rule, level, module-relative file, line range and
// the message text. It carries no source bytes (the snippet and context
// regions of SARIF are never read), and nothing in the file is executed or
// expanded. Malformed input is refused with the rule and the file named, never
// with the content of the line.
package sast

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxSarifBytes = 64 << 20
	maxMessage    = 400
	maxResults    = 200000 // results over all runs; a larger file is refused, not truncated
)

// Finding is one SARIF result.
type Finding struct {
	Tool    string `json:"tool"`
	Rule    string `json:"rule"`
	Level   string `json:"level"` // error, warning, note or none
	File    string `json:"file"`  // slash-separated, relative to the module root
	Start   int    `json:"start_line"`
	End     int    `json:"end_line"`
	Message string `json:"message"`
	// Func is the enclosing function when the tool names one (SARIF
	// logicalLocations); ResolveFuncs fills it for the rest. Name only.
	Func string `json:"func,omitempty"`
}

// flexInt reads a line number written as a number or, as some gosec versions
// do, as a string ("12" or "12-14": the first number is taken).
type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if i := strings.IndexByte(s, '-'); i > 0 {
		s = s[:i]
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return fmt.Errorf("not a line number")
	}
	*f = flexInt(n)
	return nil
}

type text struct {
	Text string `json:"text"`
}

type rawLog struct {
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name  string `json:"name"`
				Rules []struct {
					ID     string `json:"id"`
					Config *struct {
						Level string `json:"level"`
					} `json:"defaultConfiguration"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex *int   `json:"ruleIndex"`
			Rule      *struct {
				ID string `json:"id"`
			} `json:"rule"`
			Level     string `json:"level"`
			Message   text   `json:"message"`
			Locations []struct {
				Logical []struct {
					Name string `json:"name"`
					Kind string `json:"kind"`
				} `json:"logicalLocations"`
				Physical struct {
					Artifact struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						Start flexInt `json:"startLine"`
						End   flexInt `json:"endLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

// Read parses the SARIF file at path. root is the module directory: absolute
// locations inside it are made relative, absolute locations outside it are an
// error. An empty root refuses every absolute location.
func Read(path, root string) ([]Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fs, err := Parse(f, root)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return fs, nil
}

// Parse is Read on a stream.
func Parse(r io.Reader, root string) ([]Finding, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxSarifBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSarifBytes {
		return nil, fmt.Errorf("SARIF larger than %d MiB", maxSarifBytes>>20)
	}
	var l rawLog
	if err := json.Unmarshal(b, &l); err != nil {
		// json errors name an offset or a type, not the content.
		return nil, fmt.Errorf("not valid SARIF JSON: %v", err)
	}
	if l.Version != "2.1.0" {
		return nil, fmt.Errorf("SARIF version %q, only 2.1.0 is read", l.Version)
	}
	if len(l.Runs) == 0 {
		return nil, fmt.Errorf("no runs")
	}
	roots := rootForms(root)
	total := 0
	for _, run := range l.Runs {
		total += len(run.Results)
	}
	if total > maxResults {
		return nil, fmt.Errorf("%d results, more than the %d that are read", total, maxResults)
	}
	var out []Finding
	for ri, run := range l.Runs {
		tool := run.Tool.Driver.Name
		if tool == "" {
			return nil, fmt.Errorf("run %d: tool.driver.name is missing", ri)
		}
		for i, r := range run.Results {
			id := r.RuleID
			if id == "" && r.Rule != nil {
				id = r.Rule.ID
			}
			if id == "" && r.RuleIndex != nil && *r.RuleIndex >= 0 && *r.RuleIndex < len(run.Tool.Driver.Rules) {
				id = run.Tool.Driver.Rules[*r.RuleIndex].ID
			}
			who := fmt.Sprintf("%s result %d", tool, i)
			if id == "" {
				return nil, fmt.Errorf("%s: no rule id", who)
			}
			who = fmt.Sprintf("%s result %d (rule %s)", tool, i, clip(id, 80))
			level := r.Level
			if level == "" {
				level = "warning"
				for _, ru := range run.Tool.Driver.Rules {
					if ru.ID == id && ru.Config != nil && ru.Config.Level != "" {
						level = ru.Config.Level
					}
				}
			}
			switch level {
			case "error", "warning", "note", "none":
			default:
				return nil, fmt.Errorf("%s: level %q is not a SARIF level", who, clip(level, 20))
			}
			if len(r.Locations) == 0 {
				return nil, fmt.Errorf("%s: no location", who)
			}
			p := r.Locations[0].Physical
			file, err := moduleRelative(p.Artifact.URI, roots)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", who, err)
			}
			start, end := int(p.Region.Start), int(p.Region.End)
			if end == 0 {
				end = start
			}
			if start < 1 || end < start {
				return nil, fmt.Errorf("%s, file %s: bad line range %d-%d", who, file, start, end)
			}
			fn := ""
			for _, lg := range r.Locations[0].Logical {
				if lg.Kind == "function" || lg.Kind == "method" {
					fn = shortName(lg.Name)
					break
				}
			}
			out = append(out, Finding{Tool: tool, Rule: id, Level: level, File: file, Start: start, End: end, Message: oneLine(r.Message.Text), Func: fn})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Start != b.Start {
			return a.Start < b.Start
		}
		return a.Tool+a.Rule < b.Tool+b.Rule
	})
	return out, nil
}

// rootForms is the absolute module root, and the same with symlinks resolved.
func rootForms(root string) []string {
	if root == "" {
		return nil
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil
	}
	forms := []string{abs}
	if r, err := filepath.EvalSymlinks(abs); err == nil && r != abs {
		forms = append(forms, r)
	}
	return forms
}

// moduleRelative turns a SARIF artifact uri into a clean, slash-separated path
// below the module root. Anything that would leave the root is an error.
func moduleRelative(uri string, roots []string) (string, error) {
	if uri == "" {
		return "", fmt.Errorf("location has no file")
	}
	p := uri
	if strings.Contains(uri, "://") || strings.HasPrefix(uri, "file:") {
		u, err := url.Parse(uri)
		if err != nil || u.Scheme != "file" || (u.Host != "" && u.Host != "localhost") {
			return "", fmt.Errorf("file uri is not a local file: %q", clip(uri, 80))
		}
		p = u.Path
	} else if dec, err := url.PathUnescape(uri); err == nil {
		p = dec
	}
	if strings.ContainsRune(p, 0) {
		return "", fmt.Errorf("file name has a NUL byte")
	}
	p = filepath.FromSlash(p)
	if filepath.IsAbs(p) {
		p = filepath.Clean(p)
		ok := false
		for _, r := range roots {
			if rel, err := filepath.Rel(r, p); err == nil && inside(rel) {
				p, ok = rel, true
				break
			}
		}
		if !ok {
			return "", fmt.Errorf("absolute path %q is outside the module root", clip(uri, 80))
		}
	} else {
		p = filepath.Clean(p)
	}
	if !inside(p) {
		return "", fmt.Errorf("path %q leaves the module root", clip(uri, 80))
	}
	return filepath.ToSlash(p), nil
}

// inside reports whether a cleaned relative path stays below its base.
func inside(rel string) bool {
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) && rel != "."
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

func oneLine(s string) string {
	return clip(strings.Join(strings.Fields(s), " "), maxMessage)
}

// shortName keeps a plain Go identifier of at most 80 bytes (the last dotted
// part, without a receiver); anything else is dropped rather than kept.
func shortName(n string) string {
	if i := strings.LastIndexByte(n, '.'); i >= 0 {
		n = n[i+1:]
	}
	if n == "" || len(n) > 80 {
		return ""
	}
	for i, r := range n {
		if !(r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || i > 0 && r >= '0' && r <= '9') {
			return ""
		}
	}
	return n
}
