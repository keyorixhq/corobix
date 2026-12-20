//go:build dualpair

// Worked example of the version differential (oraclekit.Compare): two released
// versions of one library, loaded as dualpair/old and dualpair/new by mkpair.sh,
// each wrapped in a tiny Adapter. Only the public API is used.
package dualpair

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/keyorixhq/fuzz-harness/oraclekit"

	newcbor "dualpair/new"
	oldcbor "dualpair/old"
)

type fnAdapter struct {
	name string
	run  func([]byte) oraclekit.Result
}

func (a fnAdapter) Name() string                   { return a.name }
func (a fnAdapter) Run(in []byte) oraclekit.Result { return a.run(in) }

// errClass keeps the unqualified type name of an error: messages and package
// paths differ between the builds and would drown the signal.
func errClass(err error) string {
	if err == nil {
		return ""
	}
	t := fmt.Sprintf("%T", err)
	return t[strings.LastIndex(t, ".")+1:]
}

func oldAdapter() oraclekit.Adapter {
	dm, _ := oldcbor.DecOptions{DefaultMapType: reflect.TypeOf(map[any]any(nil))}.DecMode()
	return fnAdapter{"old", func(in []byte) oraclekit.Result {
		var v any
		if err := dm.Unmarshal(in, &v); err != nil {
			return oraclekit.Result{ErrClass: errClass(err)}
		}
		return oraclekit.Result{Value: oraclekit.Render(v)}
	}}
}

func newAdapter() oraclekit.Adapter {
	dm, _ := newcbor.DecOptions{DefaultMapType: reflect.TypeOf(map[any]any(nil))}.DecMode()
	return fnAdapter{"new", func(in []byte) oraclekit.Result {
		var v any
		if err := dm.Unmarshal(in, &v); err != nil {
			return oraclekit.Result{ErrClass: errClass(err)}
		}
		return oraclekit.Result{Value: oraclekit.Render(v)}
	}}
}

var seeds = [][]byte{
	{0xa2, 0x01, 0x02, 0x03, 0x04},
	{0x83, 0x01, 0x02, 0x03},
	{0xa2, 0x61, 0x61, 0x01, 0x61, 0x62, 0x82, 0xf5, 0xf6},
	{0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0},
	{0x9f, 0x01, 0x02, 0xff},
	{0xc1, 0x1a, 0x51, 0x4b, 0x67, 0xb0},
	{0x44, 1, 2, 3, 4},
	{0xa2, 0x01, 0x02, 0x01, 0x03}, // duplicate map key
	{0x1c},                         // reserved additional info
}

// expected lists the differences that are understood. Empty entries are not
// allowed: every one needs a reason a reviewer can check.
var expected = []oraclekit.Expected{{
	ID: "epoch-time-out-of-int64",
	Reason: "v2.7.0 returns a meaningless time.Time for an epoch-time (tag 1) float that does not fit int64; " +
		"v2.10.0 rejects it with UnmarshalTypeError (\"overflows Go's int64\"). Intended stricter decoding, found by this oracle on its first run.",
	Match: func(in []byte, o, n oraclekit.Result) bool {
		return len(in) > 0 && in[0] == 0xc1 && o.ErrClass == "" && n.ErrClass == "UnmarshalTypeError"
	},
}}

func FuzzVersionDiff(f *testing.F) {
	for _, s := range seeds {
		f.Add(s)
	}
	o, n := oldAdapter(), newAdapter()
	var tally oraclekit.Tally
	f.Fuzz(func(t *testing.T, b []byte) {
		d := oraclekit.Compare(o, n, b, expected)
		tally.Add(d)
		if err := d.Err(len(b)); err != nil {
			t.Fatal(err)
		}
	})
}

// TestVersionDiffClassification pins the three verdicts on constructed inputs.
func TestVersionDiffClassification(t *testing.T) {
	o, n := oldAdapter(), newAdapter()
	bits := math.Float64bits(1e30) // epoch seconds far beyond int64
	huge := append([]byte{0xc1, 0xfb}, byte(bits>>56), byte(bits>>48), byte(bits>>40), byte(bits>>32), byte(bits>>24), byte(bits>>16), byte(bits>>8), byte(bits))
	var tally oraclekit.Tally
	for _, s := range seeds {
		tally.Add(oraclekit.Compare(o, n, s, expected))
	}
	d := oraclekit.Compare(o, n, huge, expected)
	tally.Add(d)
	if d.Verdict != oraclekit.ExpectedDifference || d.ExpectedID != "epoch-time-out-of-int64" {
		t.Fatalf("constructed input: verdict %v (%s vs %s)", d.Verdict, d.Old, d.New)
	}
	if d2 := oraclekit.Compare(o, n, huge, nil); d2.Verdict != oraclekit.CandidateDefect {
		t.Fatalf("without the expected entry the same disagreement is a candidate defect, got %v", d2.Verdict)
	}
	t.Logf("agree=%d expected=%v defects=%d", tally.Agree, tally.Expected, tally.Defects)
	if tally.Defects != 0 {
		t.Fatal("seeds must not produce candidate defects")
	}
}
