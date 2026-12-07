package uritemplatewave1

// Input-to-sink taint harness (harnesses/fuzzguard/taint) for URI template
// expansion. A template with a FIXED scheme and host expands a variable whose
// value carries the marker; the expanded URL is parsed and its authority is
// reported as a host sink. Pre-registered contract: with simple, path, label,
// path-parameter, query and query-continuation operators the variable can never
// reach the host (reserved '+' and fragment '#' expansion are excluded: they
// allow '@' and '/' by design). Variable-in-host templates are out of scope.

import (
	"net/url"
	"os"
	"testing"

	"github.com/yosida95/uritemplate/v3"

	"fuzzcorpus/fuzzguard/taint"
)

var taintOps = []string{"", "/", ".", ";", "?", "&"}

// taintBase is the fixed prefix. With TAINT_PLANT=1 the variable directly follows
// the host (a variable-in-host template, out of contract) as a sensitivity check
// that the harness can flag an authority change; it is not a finding.
var taintBase = "https://api.example.com/v1"

func init() {
	if os.Getenv("TAINT_PLANT") == "1" {
		taintBase = "https://api.example.com"
	}
}

func FuzzTaintExpandHost(f *testing.F) {
	f.Add(uint8(0), "a", true)
	f.Add(uint8(1), "@x", false)
	f.Fuzz(func(t *testing.T, op uint8, val string, explode bool) {
		taint.Reset()
		defer taint.Check(t.Fatalf)
		spec := "{" + taintOps[int(op)%len(taintOps)] + "id"
		if explode {
			spec += "*"
		}
		spec += "}"
		tmpl, err := uritemplate.New(taintBase + spec)
		if err != nil {
			return
		}
		vals := uritemplate.Values{}
		vals.Set("id", uritemplate.String(taint.Str(val)))
		out, err := tmpl.Expand(vals)
		if err != nil {
			return
		}
		u, err := url.Parse(out)
		if err != nil {
			return
		}
		taint.Sink(taint.Host, "uritemplate.expanded.authority", u.Host+"|"+u.User.String())
	})
}
