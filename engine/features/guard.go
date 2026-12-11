package features

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// MaxField is the longest value any exported field may have, in bytes.
const MaxField = 128

// The guard looks for pieces of an input, not only the whole of it. A piece is
// this long in each representation; a shorter input is looked for whole.
const (
	rawPiece    = 12 // 12 input bytes
	hexPiece    = 24 // 12 input bytes
	base64Piece = 16 // 12 input bytes
	quotedPiece = 16 // 4 to 16 input bytes, Go-escaped
	// MinInput is the shortest input the guard looks for. Anything shorter
	// occurs by chance in ordinary text ("a", "ok"), so a match would say nothing.
	MinInput = 6
)

// Leak says that an output holds (a piece of) an input. It never carries the
// matched bytes: only which input, by position, and in which representation.
type Leak struct {
	Input int    // index into the inputs given to CheckOutput
	Form  string // raw, hex, base64 or go-quoted
}

func (l *Leak) Error() string {
	return fmt.Sprintf("output refused: it holds bytes of input #%d (%s)", l.Input, l.Form)
}

// CheckOutput fails when out holds any of the inputs, or a piece of one: raw,
// hex-encoded (either case), base64-encoded (standard or URL alphabet, any
// alignment) or escaped the way strconv.Quote writes it. Any command that must
// not let crash bytes out can call it on what it is about to print.
//
// It does not see: inputs shorter than MinInput; pieces shorter than 12 bytes
// of a longer input; hex written with separators (a hex dump) or base64 broken
// over lines; compression, encryption or any other transformation.
func CheckOutput(out []byte, inputs ...[]byte) error {
	g := grams{s: string(out), sets: map[int]map[string]bool{}}
	for i, in := range inputs {
		if len(in) < MinInput {
			continue
		}
		if g.shares(string(in), rawPiece, 1) {
			return &Leak{i, "raw"}
		}
		h := hex.EncodeToString(in)
		if g.shares(h, hexPiece, 2) || g.shares(strings.ToUpper(h), hexPiece, 2) {
			return &Leak{i, "hex"}
		}
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			// Three starting offsets cover every alignment an excerpt can have
			// inside a longer base64 text.
			for off := 0; off < 3; off++ {
				part := in[off:]
				// Whole 3-byte groups only: the last characters of a partial
				// group change with the bytes that follow.
				s := enc.EncodeToString(part[:len(part)/3*3])
				if len(s) >= 8 && g.shares(s, base64Piece, 4) {
					return &Leak{i, "base64"}
				}
			}
		}
		q := strconv.Quote(string(in))
		q = q[1 : len(q)-1]
		if q != string(in) && g.shares(q, quotedPiece, 1) {
			return &Leak{i, "go-quoted"}
		}
	}
	return nil
}

// CheckFields fails when a value is longer than max bytes. names and values
// belong together; the error names the field and never shows the value.
func CheckFields(max int, names, values []string) error {
	for i, v := range values {
		if len(v) > max {
			name := strconv.Itoa(i)
			if i < len(names) {
				name = names[i]
			}
			return fmt.Errorf("output refused: field %s is %d bytes long, the limit is %d", name, len(v), max)
		}
	}
	return nil
}

// grams indexes the substrings of one text by length, so many inputs can be
// looked for without scanning the text once per piece.
type grams struct {
	s    string
	sets map[int]map[string]bool
}

// shares reports whether the text holds a piece of needle: any substring of
// length n starting at a multiple of step, or all of needle when it is shorter.
func (g grams) shares(needle string, n, step int) bool {
	if needle == "" {
		return false
	}
	if len(needle) <= n {
		return strings.Contains(g.s, needle)
	}
	set := g.sets[n]
	if set == nil {
		set = map[string]bool{}
		for i := 0; i+n <= len(g.s); i++ {
			set[g.s[i:i+n]] = true
		}
		g.sets[n] = set
	}
	for i := 0; i+n <= len(needle); i += step {
		if set[needle[i:i+n]] {
			return true
		}
	}
	return false
}
