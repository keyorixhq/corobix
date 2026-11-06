// Package uritemplatewave1 fuzzes github.com/yosida95/uritemplate/v3 v3.0.2
// (DashDiag origin/main 590a11b8 pin, indirect via modelcontextprotocol/go-sdk
// v1.8.0).
//
// Reach: go-sdk uses it server-side only. AddResourceTemplate parses a
// developer-supplied template with New; serverResourceTemplate.Matches runs a
// client-supplied resource URI through New(...).Regexp().MatchString. DashDiag
// registers no resource templates, so it is linked but not reachable there.
// Keyorix does not link it. The template is therefore developer input, the URI
// is (in other go-sdk servers) remote input.
//
// Oracles, for every template New accepts:
//
//	REGEXP       Regexp() (regexp.MustCompile inside) never panics
//	SELF-REGEXP  Regexp() accepts Expand(vals) for string values
//	SELF-MATCH   Match(Expand(vals)) != nil (the library's own VM)
//	DIFF         for a fuzzed URI, Regexp().MatchString(u) == (Match(u) != nil)
//	all          FuzzGuard (hang) and bounded allocation (Match copies the
//	             capture map per thread)
package uritemplatewave1

import (
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/yosida95/uritemplate/v3"

	"fuzzcorpus/fuzzguard"
)

func guarded(t *testing.T, label string, n int, fn func()) {
	t.Helper()
	fuzzguard.FuzzGuard(t.Fatalf, label, func() {
		fuzzguard.FuzzAssertBoundedAllocation(t.Errorf, label, n, 16<<20, 8<<10, fn)
	})
}

type outcome struct {
	expanded              string
	expandErr             error
	selfRegexp, selfMatch bool
	reMatch, vmMatch      bool
	reEmpty               bool // Regexp accepts ""
	uriRunes              int  // runes as the matcher steps (invalid byte = 1)
	uriHasComma           bool // the fuzzed URI contains a ','
}

// runesAsMatcherSees counts steps the way (*matcher).at does:
// utf8.DecodeRuneInString widths, so an invalid byte counts as one.
func runesAsMatcherSees(s string) int {
	n := 0
	for i := 0; i < len(s); n++ {
		_, w := utf8.DecodeRuneInString(s[i:])
		i += w
	}
	return n
}

// KNOWN-FINDING SKIP: uritemplate-1 (v3.0.2, still present; default branch
// identical). Template.Match's cost grows with the prefix max-length
// ({var:N}): (*matcher).add deep-copies the capture map per thread and the
// prefix compiles to ~N states, so N=9999 costs GBs and seconds per call.
// Waiver: skip ONLY the Match calls (SELF-MATCH, DIFF) when some prefix
// max-length exceeds matchPrefixCap; New/Expand/Regexp and SELF-REGEXP still
// run. TestKnownFindingURITemplate1Canary (child process, pinned version)
// turns red when Match stops amplifying; then delete this skip.
//
// Second trigger (uritemplate-1b, found 2026-11-06 on pve01; same root cause,
// no prefix modifier needed): the per-thread capture-map copy makes one Match
// quadratic in the INPUT length, so {a,b} + a few KB of literal + {c,d}
// already costs GBs. Waiver: also skip Match when the template, the expanded
// string or the fuzzed URI is longer than matchLenCap bytes (200 bytes costs
// ~10 MB and ~10 ms). TestKnownFindingURITemplate1bCanary pins it with a
// synthetic template (public-safe, no saved input).
const matchPrefixCap = 64

const matchLenCap = 256

// maxPrefix returns the largest ":N" prefix modifier inside an expression.
// Only meaningful for templates New accepted (valid syntax).
func maxPrefix(s string) int {
	max, in := 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '{':
			in = true
		case c == '}':
			in = false
		case c == ':' && in:
			n, j := 0, i+1
			for ; j < len(s) && s[j] >= '0' && s[j] <= '9'; j++ {
				n = n*10 + int(s[j]-'0')
			}
			if n > max {
				max = n
			}
			i = j - 1
		}
	}
	return max
}

// Skip accounting: WAVE1_REACH gets 'M' (Match skipped, uritemplate-1) or
// 'C' (Match checked) per accepted template, plus 'X' / 'Y' / 'Z' when a DIFF
// is waived (uritemplate-2 / uritemplate-3 / uritemplate-4).
var reachFile *os.File

func init() {
	if p := os.Getenv("WAVE1_REACH"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			reachFile = f
		}
	}
}

func reach(b byte) {
	if reachFile != nil {
		_, _ = reachFile.Write([]byte{b})
	}
}

// run exercises one template. Returns ok=false when New rejects it.
func run(tmplStr, val, uri string) (o outcome, ok bool) {
	tmpl, err := uritemplate.New(tmplStr)
	if err != nil {
		return o, false
	}
	skipMatch := !waiversOff() && (maxPrefix(tmplStr) > matchPrefixCap || len(tmplStr) > matchLenCap || len(uri) > matchLenCap)
	if skipMatch {
		reach('M')
	} else {
		reach('C')
	}
	_ = tmpl.Raw()
	re := tmpl.Regexp()
	vals := uritemplate.Values{}
	for _, n := range tmpl.Varnames() {
		vals.Set(n, uritemplate.String(val))
	}
	o.expanded, o.expandErr = tmpl.Expand(vals)
	if o.expandErr == nil {
		o.selfRegexp = re.MatchString(o.expanded)
		o.selfMatch = skipMatch || (!waiversOff() && len(o.expanded) > matchLenCap) || tmpl.Match(o.expanded) != nil
	}
	o.reMatch = re.MatchString(uri)
	o.reEmpty = re.MatchString("")
	o.uriRunes = runesAsMatcherSees(uri)
	o.uriHasComma = strings.Contains(uri, ",")
	if skipMatch {
		o.vmMatch = o.reMatch
	} else {
		o.vmMatch = tmpl.Match(uri) != nil
	}
	return o, true
}

// check returns the name of the first violated oracle, or "".
func check(o outcome) string {
	switch {
	case o.expandErr == nil && !o.selfRegexp:
		return "SELF-REGEXP"
	case o.expandErr == nil && !o.selfMatch:
		return "SELF-MATCH"
	case o.reMatch != o.vmMatch:
		return "DIFF"
	}
	return ""
}

// KNOWN-FINDING SKIP: uritemplate-2 (informational, v3.0.2). Regexp() does
// not encode variable NAMES for named operators (? ; &), so it accepts
// URIs no expansion can produce, where Match correctly rejects them
// (upstream #12 is the related, opposite-direction report). Waived ONLY in
// that direction (Regexp accepts, Match rejects) AND only for a template
// with a named-operator expression; every other DIFF still fails.
// TestKnownFindingURITemplate2Canary turns red if it stops reproducing.
//
// KNOWN-FINDING SKIP: uritemplate-3 (informational, v3.0.2). match() seeds
// the program at position 0 with next = "a rune follows the current one"
// instead of "a current rune exists", so opLineEnd passes with one rune
// unread: a template that can match "" Matches any one-rune URI (the
// matcher steps by rune, so a multi-byte rune counts as one). Waived ONLY
// when Match accepts, Regexp rejects, the URI is exactly one rune as the
// matcher decodes it, and the template's regexp accepts "".
// TestKnownFindingURITemplate3Canary.
//
// KNOWN-FINDING SKIP: uritemplate-4 (informational, v3.0.2; a further
// direction of uritemplate-2's family, logged 2026-11-04 from the Mac smoke
// run). For an exploded path or label expression ({/v*} or {.v*}) Regexp()
// lets a raw ',' through inside a value where Match rejects it. Waived ONLY
// in that direction (Regexp accepts, Match rejects), ONLY when the template
// has an exploded '/' or '.' expression, AND ONLY when the fuzzed URI contains
// a ','. TestKnownFindingURITemplate4Canary.
func diffWaived(tmplStr string, o outcome) bool {
	return diffWaivedFor(tmplStr, o) != 0
}

// diffWaivedFor returns 'X' (uritemplate-2), 'Y' (uritemplate-3),
// 'Z' (uritemplate-4) or 0.
func diffWaivedFor(tmplStr string, o outcome) byte {
	switch {
	case o.reMatch && !o.vmMatch && hasNamedExpr(tmplStr):
		return 'X'
	case !o.reMatch && o.vmMatch && o.uriRunes == 1 && o.reEmpty:
		return 'Y'
	case o.reMatch && !o.vmMatch && o.uriHasComma && hasExplodedPathOrLabel(tmplStr):
		return 'Z'
	}
	return 0
}

// hasExplodedPathOrLabel reports whether some expression starts with the
// '/' or '.' operator and explodes a variable ('*' before its closing '}').
func hasExplodedPathOrLabel(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '{' || (s[i+1] != '/' && s[i+1] != '.') {
			continue
		}
		end := strings.IndexByte(s[i:], '}')
		if end < 0 {
			return false
		}
		if strings.IndexByte(s[i:i+end], '*') >= 0 {
			return true
		}
		i += end
	}
	return false
}

func hasNamedExpr(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '{' && (s[i+1] == '?' || s[i+1] == ';' || s[i+1] == '&') {
			return true
		}
	}
	return false
}

func FuzzURITemplate(f *testing.F) {
	for _, s := range [][3]string{
		{"http://example.com/{id}", "42", "http://example.com/7"},
		{"file:///{+path}", "a/b c", "file:///etc/passwd"},
		{"x://{?q,lang}", "v", "x://?q=1&lang=en"},
		{"x://h{/seg*}{#frag}", "s", "x://h/a/b#f"},
		{"x://{;p:3}{.ext}{&k}", "abcdef", "x://;p=abc.e&k=1"},
		{"x://{a,b,c}", "%41", "x://1,2,3"},
	} {
		f.Add(s[0], s[1], s[2])
	}
	f.Fuzz(func(t *testing.T, tmplStr, val, uri string) {
		if len(tmplStr) > 4096 || len(val) > 256 || len(uri) > 1024 {
			return
		}
		var o outcome
		var ok bool
		guarded(t, "uritemplate", len(tmplStr)+len(val)+len(uri), func() {
			o, ok = run(tmplStr, val, uri)
		})
		if !ok {
			return
		}
		v := check(o)
		if v == "DIFF" {
			if w := diffWaivedFor(tmplStr, o); w != 0 && !waiversOff() {
				reach(w) // 'X' uritemplate-2, 'Y' uritemplate-3, 'Z' uritemplate-4
				return
			}
		}
		if v != "" {
			// classes only, never the strings themselves
			t.Fatalf("%s: template len %d, value len %d, uri len %d, expanded len %d",
				v, len(tmplStr), len(val), len(uri), len(o.expanded))
		}
	})
}

// Calibration: each oracle fires on a planted violation and stays quiet on
// a consistent outcome.
func TestOracleCalibration(t *testing.T) {
	good := outcome{selfRegexp: true, selfMatch: true, reMatch: true, vmMatch: true}
	if v := check(good); v != "" {
		t.Fatalf("green case flagged %s", v)
	}
	for want, o := range map[string]outcome{
		"SELF-REGEXP": {selfMatch: true},
		"SELF-MATCH":  {selfRegexp: true},
		"DIFF":        {selfRegexp: true, selfMatch: true, reMatch: true},
	} {
		if got := check(o); got != want {
			t.Errorf("planted %s: got %q", want, got)
		}
	}
	// and on real data: a known-good template is green end to end
	o, ok := run("http://example.com/{id}", "42", "http://example.com/7")
	if !ok || check(o) != "" || !strings.HasSuffix(o.expanded, "/42") {
		t.Fatalf("known-good template not green: ok=%v check=%q", ok, check(o))
	}
}
