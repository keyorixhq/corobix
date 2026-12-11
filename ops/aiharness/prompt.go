package main

import (
	"fmt"
	"os"
	"strings"
)

// maxFeedbackLines is how much of a compiler error goes into the next prompt.
const maxFeedbackLines = 40

// BuildPrompt assembles the model input for one function: instructions, the
// signature, the declarations of the types it mentions, the doc comment, the
// test callers and an optional note (the template catalogue's failure). The
// function body, issue trackers and advisories are never read here.
func BuildPrompt(root string, f *Function, noteFile, feedback string) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "Write one Go fuzz harness file for the function %s.\n", f.ID)
	fmt.Fprintf(&b, "Reply with exactly one fenced Go code block and nothing that matters outside it.\n")
	fmt.Fprintf(&b, "The file is a _test.go file in the new package `aiharness` at the module root; import the code under test as %q.\n", f.ImpPath)
	fmt.Fprintf(&b, "It must contain a func FuzzXxx(f *testing.F) with f.Add seed inputs that run clean, and the oracle must fail on a wrong result, not only on a panic.\n")
	fmt.Fprintf(&b, "Use only the standard library and this module. No os/exec, net, syscall, unsafe or plugin, no file paths.\n\n")
	b.WriteString("## Signature\n```go\n" + f.Signature() + "\n```\n\n")
	if tys := f.MentionedTypes(); len(tys) > 0 {
		b.WriteString("## Types the signature mentions\n```go\n" + strings.Join(tys, "\n\n") + "\n```\n\n")
	}
	if d := f.Doc(); d != "" {
		b.WriteString("## Doc comment\n" + d + "\n\n")
	}
	callers, err := TestCallers(root, f)
	if err != nil {
		return "", err
	}
	if len(callers) > 0 {
		b.WriteString("## Callers in the module's tests\n```go\n" + strings.Join(callers, "\n\n") + "\n```\n\n")
	}
	if noteFile != "" {
		n, err := os.ReadFile(noteFile)
		if err != nil {
			return "", err
		}
		b.WriteString("## Why the template catalogue could not do it\n" + strings.TrimSpace(string(n)) + "\n\n")
	}
	if feedback != "" {
		b.WriteString("## Your previous attempt failed\n" + feedback + "\n")
	}
	return b.String(), nil
}

// FirstLines keeps the first n lines of s.
func FirstLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}
