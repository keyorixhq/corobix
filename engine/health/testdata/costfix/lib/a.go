// Package lib is the target of the cost-mutant tests: tiny, with a cheap result.
package lib

type T struct{}

// Scan counts the 'x' bytes after the second one. It has a []byte parameter.
func Scan(b []byte) int {
	n := 0
	for i := 0; i < len(b); i++ {
		if b[i] == 'x' && i >= 2 {
			n++
		}
	}
	return n
}

// Name has a string parameter that is not the first parameter.
func Name(n int, s string) int {
	if len(s) > n {
		return len(s) - n
	}
	return 0
}

// Count has no input parameter: only goroutine and net make sense for it.
func Count(n, m int) int { return n + m }

// Wrap calls Scan and has a condition of its own.
func Wrap(b []byte) int {
	if len(b) == 0 {
		return -1
	}
	return Scan(b)
}

// Unnamed has a []byte parameter without a name: nothing can read it.
func Unnamed(_ []byte, k int) int { return k }

// Method is a method with a string parameter.
func (t *T) Method(s string) int { return len(s) }
