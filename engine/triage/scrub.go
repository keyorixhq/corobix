package triage

import (
	"os"
	"strings"
)

// Scrub removes machine-specific paths from text that will be saved or shared.
func Scrub(s, root string) string {
	repl := []string{}
	if root != "" {
		repl = append(repl, root, "<module>")
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		repl = append(repl, h, "~")
	}
	return strings.NewReplacer(repl...).Replace(s)
}
