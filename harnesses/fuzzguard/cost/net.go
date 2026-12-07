package cost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// ErrBlocked is what the recorder returns instead of connecting.
var ErrBlocked = errors.New("cost: network access blocked by the fuzz harness")

// NetRecorder never connects anywhere. As a DialContext it fails every dial; as
// a RoundTripper it fails every request. Either way it records the address.
// Destinations on the allow list are reported as expected.
type NetRecorder struct {
	mu      sync.Mutex
	allowed map[string]bool
	dialed  map[string]int
	out, in atomic.Int64
}

// NewNetRecorder returns a recorder; allow lists host:port (or bare host)
// destinations the harness expects.
func NewNetRecorder(allow ...string) *NetRecorder {
	r := &NetRecorder{allowed: map[string]bool{}, dialed: map[string]int{}}
	for _, a := range allow {
		r.allowed[a] = true
	}
	return r
}

func (r *NetRecorder) record(addr string) {
	r.mu.Lock()
	r.dialed[addr]++
	r.mu.Unlock()
}

// Note records a destination the harness itself dialed (for example inside a
// stub dial func) without failing it.
func (r *NetRecorder) Note(addr string) { r.record(addr) }

// AddOut and AddIn count bytes for transports that are not a net.Conn.
func (r *NetRecorder) AddOut(n int) { r.out.Add(int64(n)) }
func (r *NetRecorder) AddIn(n int)  { r.in.Add(int64(n)) }

// DialContext fits net.Dialer.DialContext and http.Transport.DialContext.
func (r *NetRecorder) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	r.record(addr)
	return nil, fmt.Errorf("%w (%s)", ErrBlocked, network)
}

// RoundTrip fits http.RoundTripper (assign to http.DefaultTransport, or to a
// client's Transport, while the target runs).
func (r *NetRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.record(req.URL.Host)
	return nil, ErrBlocked
}

// Dials returns the recorded destinations, sorted.
func (r *NetRecorder) Dials() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var d []string
	for a := range r.dialed {
		d = append(d, a)
	}
	sort.Strings(d)
	return d
}

// Unexpected returns the recorded destinations that are not on the allow list
// (matched as host:port, or as host alone).
func (r *NetRecorder) Unexpected() []string {
	var bad []string
	for _, a := range r.Dials() {
		host := a
		if h, _, err := net.SplitHostPort(a); err == nil {
			host = h
		}
		if !r.allowed[a] && !r.allowed[host] {
			bad = append(bad, a)
		}
	}
	return bad
}

// AssertNoUnexpectedDial fails when the target tried to reach anything that is
// not allowed. The message carries only the count and a host class, never the
// address: it comes from a fuzzed document's own $ref/URL.
func (r *NetRecorder) AssertNoUnexpectedDial(fatalf func(format string, args ...any), label string) {
	if bad := r.Unexpected(); len(bad) > 0 {
		fatalf("UNEXPECTED-DIAL: %s: %d destination(s) outside the allow list (first host class: %s)", label, len(bad), hostClass(bad[0]))
	}
}

func hostClass(a string) string {
	h := a
	if x, _, err := net.SplitHostPort(a); err == nil {
		h = x
	}
	switch {
	case h == "localhost" || strings.HasPrefix(h, "127.") || h == "::1":
		return "loopback"
	case net.ParseIP(h) != nil:
		return "ip-literal"
	default:
		return "name"
	}
}

// WrapConn counts the bytes written (out) and read (in) through c.
func (r *NetRecorder) WrapConn(c net.Conn) net.Conn { return &countConn{Conn: c, r: r} }

type countConn struct {
	net.Conn
	r *NetRecorder
}

func (c *countConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.r.out.Add(int64(n))
	return n, err
}

func (c *countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.r.in.Add(int64(n))
	return n, err
}

// Bytes returns the counted bytes (client to server, server to client).
func (r *NetRecorder) Bytes() (out, in int64) { return r.out.Load(), r.in.Load() }

// AssertBoundedSend fails when the client wrote more than floor + ratio*in
// bytes: a small hostile reply must not make the client send a lot.
func (r *NetRecorder) AssertBoundedSend(fatalf func(format string, args ...any), label string, floor int64, ratio float64) {
	out, in := r.Bytes()
	if limit := float64(floor) + ratio*float64(in); float64(out) > limit {
		fatalf("NET-AMPLIFICATION: %s: client wrote %d B after reading %d B (limit %.0f)", label, out, in, limit)
	}
}
