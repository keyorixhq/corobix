package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"regexp"
	"strings"
)

// FailureLine is the redacted form of one failure line. Free text from the
// test output NEVER appears in it: only a source site, a kind, and a short
// sha256 of the message. Test names are kept only when they look like a name
// (safeName); otherwise they are replaced by their hash.
type FailureLine struct {
	Kind   string `json:"kind"`           // test-failure | panic | fatal
	Site   string `json:"site,omitempty"` // base name of the file and line, e.g. x_test.go:42
	Test   string `json:"test,omitempty"` // failing test name, or name#sha256:12
	MsgSHA string `json:"msg_sha256"`     // first 12 hex of sha256 of the message text
	Count  int    `json:"count"`          // how often this exact line was seen in the copy
}

// Parsed is what one copy's output says.
type Parsed struct {
	Runs     int
	Fails    int
	Failures []FailureLine
}

const maxFailureLines = 5

var (
	safeNameRE = regexp.MustCompile(`^[A-Za-z0-9_.#/-]{1,64}$`)
	siteRE     = regexp.MustCompile(`^\s+([A-Za-z0-9_.-]+\.go):([0-9]+): (.*)$`)
	failRE     = regexp.MustCompile(`^(\s*)--- FAIL: (\S+) \(`)
)

func shaShort(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:12]
}

func fullSHA(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// goTestName is how `go test -v` prints a subtest name (spaces become '_').
func goTestName(s string) string { return strings.ReplaceAll(s, " ", "_") }

func redactName(n string) string {
	if safeNameRE.MatchString(n) {
		return n
	}
	return "name#sha256:" + shaShort(n)
}

// parseOutput reads the -test.v output of one copy and counts runs and failing
// runs of target `fn` (or, with input != "", of subtest fn/input). Output is
// never stored; lines longer than the buffer are looked at by prefix only.
func parseOutput(r io.Reader, fn, input string) Parsed {
	var p Parsed
	target := fn
	if input != "" {
		target = fn + "/" + goTestName(input)
	}
	idx := map[string]int{}
	add := func(f FailureLine) {
		k := f.Kind + "|" + f.Site + "|" + f.Test + "|" + f.MsgSHA
		if i, ok := idx[k]; ok {
			p.Failures[i].Count++
			return
		}
		if len(p.Failures) >= maxFailureLines {
			return
		}
		idx[k] = len(p.Failures)
		f.Count = 1
		p.Failures = append(p.Failures, f)
	}
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, isPrefix, err := br.ReadLine()
		if len(line) > 0 || err == nil {
			s := string(line)
			for isPrefix { // drop the rest of an over-long line
				_, isPrefix, err = br.ReadLine()
				if err != nil {
					break
				}
			}
			switch {
			case s == "=== RUN   "+target:
				p.Runs++
			case strings.HasPrefix(s, "panic: "):
				add(FailureLine{Kind: "panic", MsgSHA: shaShort(s)})
			case strings.HasPrefix(s, "fatal error: "):
				add(FailureLine{Kind: "fatal", MsgSHA: shaShort(s)})
			default:
				if m := failRE.FindStringSubmatch(s); m != nil {
					name := m[2]
					if (input == "" && m[1] == "" && name == fn) || (input != "" && name == target) {
						p.Fails++
					}
				} else if m := siteRE.FindStringSubmatch(s); m != nil {
					add(FailureLine{Kind: "test-failure", Site: m[1] + ":" + m[2], MsgSHA: shaShort(m[3])})
				}
			}
		}
		if err != nil {
			break
		}
	}
	return p
}
