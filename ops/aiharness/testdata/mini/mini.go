// Package mini is a synthetic module for the aiharness tests.
package mini

import "errors"

// Limits holds the bounds of a parse.
type Limits struct {
	Max  int
	Name string
}

// Secret is a method of Limits: its body must never reach a prompt.
func (l Limits) Secret() string {
	return "CANARY_METHOD_BODY_41aa"
}

// unrelated is not mentioned by any signature.
type unrelated struct{ X int }

// Parse counts the letters a in b. It fails for input longer than 64 bytes.
func Parse(b []byte, l Limits) (int, error) {
	// CANARY_COMMENT_IN_BODY_9c1d
	secret := "CANARY_BODY_LITERAL_7f3a"
	_ = secret
	if len(b) > 64 || (l.Max > 0 && len(b) > l.Max) {
		return 0, errors.New("too long")
	}
	n := 0
	for _, c := range b {
		if c == 'a' {
			n++
		}
	}
	return n, nil
}

// Apply returns s with the prefix of the limits.
func (l *Limits) Apply(s string) string {
	return l.Name + s
}

// Label is a trivial accessor.
func Label() string { return "mini" }
