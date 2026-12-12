package main

import (
	"fmt"
	"strings"
)

// BuildPrompt holds the failing message, the enclosing function body of the
// failure site and the diff rules, plus the summary of the previous attempt.
func BuildPrompt(f Failure, prev string, maxLines int, harnessFile string) string {
	var b strings.Builder
	b.WriteString("A Go fuzz harness fails on a stored input. Fix the bug in the module's own code.\n\n")
	b.WriteString("Rules for the reply:\n")
	b.WriteString("- Reply with one JSON object and nothing else: {\"patch\":\"<unified diff>\",\"explanation\":\"<short text>\"}.\n")
	b.WriteString("- The patch is a unified diff with paths relative to the module root (a/ and b/ prefixes are fine) and correct hunk counts.\n")
	fmt.Fprintf(&b, "- At most %d changed lines. Only non-test .go files may change. Do not touch *_test.go, go.mod, go.sum, %s (the harness), or anything under testdata.\n", maxLines, harnessFile)
	b.WriteString("- Fix the cause: handle the bad input. Do not delete the check, do not add recover(), do not special-case the failing input.\n")
	b.WriteString("- The reply is checked by running the harness, its corpus, the module's tests and go vet.\n\n")
	b.WriteString("Failure message (the input itself is not shown):\n")
	b.WriteString(f.Message + "\n\n")
	if f.Func != "" {
		fmt.Fprintf(&b, "Function at the failure site (%s, line %d):\n%s\n\n", f.File, f.Line, f.Func)
	} else {
		b.WriteString("No frame inside the module was found in the failure output.\n\n")
	}
	if prev != "" {
		b.WriteString("Previous attempt failed:\n" + prev + "\n")
	}
	return b.String()
}
