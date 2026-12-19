// Package lib holds invented functions shaped like targets that have no comparison and no
// condition: an accessor, an error accessor, a wrapper that returns a closure, a small state
// machine with no branch and a function that only builds and returns a value. The default
// operators (cond-negate, cmp-flip, cmp-boundary) find nothing to change in any of them.
package lib

import (
	"log"
	"strconv"
)

// PosError is an error at a key path.
type PosError struct {
	key []string
	err error
}

// NewPosError wraps err at the key path key.
func NewPosError(err error, key ...string) *PosError { return &PosError{key: key, err: err} }

func (e *PosError) Error() string { return "at " + strconv.Itoa(len(e.key)) }

// Key only returns a field (accessor shape).
func (e *PosError) Key() []string { return e.key }

// Unwrap only returns the wrapped error (error accessor shape).
func (e *PosError) Unwrap() error { return e.err }

// Request is configured by options.
type Request struct {
	claims string
	seen   int
}

// Claims is what WithClaims set.
func (r *Request) Claims() string { return r.claims }

// Option changes a Request.
type Option func(*Request)

// WithClaims only returns a closure that sets the claims (closure wrapper shape).
func WithClaims(c string) Option {
	return func(r *Request) {
		r.claims = c
		r.seen++
	}
}

// Tracker follows the keys of a document.
type Tracker struct {
	keys  []string
	depth int
	notes []string
}

// Depth is how many keys were pushed.
func (t *Tracker) Depth() int { return t.depth }

// Push records a key and goes one level down (state machine shape: no branch).
func (t *Tracker) Push(k string) {
	t.keys = append(t.keys, k)
	t.depth++
	t.note(k)
	log.Printf("push %s", k)
}

func (t *Tracker) note(k string) { t.notes = append(t.notes, k) }

// Marshal only builds and returns a value.
func Marshal(name string, v int) []byte {
	b := make([]byte, 0, len(name)+8)
	b = append(b, name+"="...)
	b = strconv.AppendInt(b, int64(v+1), 10)
	return b
}
