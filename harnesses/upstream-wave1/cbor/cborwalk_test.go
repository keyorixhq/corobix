package cborwave1

import (
	"encoding/binary"
	"errors"
	"strconv"
)

// walkResult is what the independent structural walker learned about one
// top-level CBOR data item. It is deliberately NOT built on fxamacker/cbor:
// it is the oracle the library's decoder is checked against, so it must not
// share code with it.
type walkResult struct {
	end      int  // offset just past the first complete data item
	maxDepth int  // deepest array/map/tag nesting level (top-level container = 1)
	indef    bool // an indefinite-length item (major 2-5, ai 31) appeared anywhere
	tag      bool // a tag (major 6) appeared anywhere
	dupKey   bool // some map has two keys that are equal by value (see keyID)
}

var errMalformed = errors.New("malformed")

// walk scans the first CBOR data item in data (RFC 8949 §3, §5.3 structure
// only). What it checks: header well-formedness, declared lengths fit in
// the remaining bytes, nesting depth, indefinite-length and tag usage, and
// duplicate map keys for the key kinds keyID can normalise. What it does
// NOT check (so an "accepted" verdict from the library is never compared
// against these): UTF-8 validity of text strings, simple-value range rules,
// float canonical form, and duplicates among composite or float keys.
func walk(data []byte) (walkResult, error) {
	var r walkResult
	end, err := walkItem(data, 0, 0, &r, false)
	r.end = end
	return r, err
}

func walkItem(data []byte, off, depth int, r *walkResult, inIndef bool) (int, error) {
	if off >= len(data) {
		return off, errMalformed
	}
	ib := data[off]
	major, ai := ib>>5, ib&0x1f
	off++
	var arg uint64
	switch {
	case ai < 24:
		arg = uint64(ai)
	case ai == 24:
		if off+1 > len(data) {
			return off, errMalformed
		}
		arg = uint64(data[off])
		off++
	case ai == 25:
		if off+2 > len(data) {
			return off, errMalformed
		}
		arg = uint64(binary.BigEndian.Uint16(data[off:]))
		off += 2
	case ai == 26:
		if off+4 > len(data) {
			return off, errMalformed
		}
		arg = uint64(binary.BigEndian.Uint32(data[off:]))
		off += 4
	case ai == 27:
		if off+8 > len(data) {
			return off, errMalformed
		}
		arg = binary.BigEndian.Uint64(data[off:])
		off += 8
	case ai == 31:
		// indefinite length / break; handled per major type below
	default: // 28..30 reserved
		return off, errMalformed
	}

	switch major {
	case 0, 1:
		if ai == 31 {
			return off, errMalformed
		}
		return off, nil
	case 2, 3:
		if ai == 31 {
			r.indef = true
			for {
				if off >= len(data) {
					return off, errMalformed
				}
				if data[off] == 0xff {
					return off + 1, nil
				}
				// chunks must be definite-length strings of the same major type
				if data[off]>>5 != major || data[off]&0x1f == 31 {
					return off, errMalformed
				}
				var err error
				if off, err = walkItem(data, off, depth, r, true); err != nil {
					return off, err
				}
			}
		}
		if arg > uint64(len(data)-off) {
			return off, errMalformed
		}
		return off + int(arg), nil
	case 4, 5:
		depth++
		if depth > r.maxDepth {
			r.maxDepth = depth
		}
		var keys map[string]bool
		if major == 5 {
			keys = map[string]bool{}
		}
		items := 0 // data items consumed (a map pair is 2)
		per := 1
		if major == 5 {
			per = 2
		}
		if ai == 31 {
			r.indef = true
			for {
				if off >= len(data) {
					return off, errMalformed
				}
				if data[off] == 0xff {
					if items%per != 0 { // a map ended mid-pair
						return off, errMalformed
					}
					return off + 1, nil
				}
				var err error
				start := off
				if off, err = walkItem(data, off, depth, r, false); err != nil {
					return off, err
				}
				if major == 5 && items%2 == 0 {
					noteKey(keys, data[start:off], r)
				}
				items++
			}
		}
		// every item needs at least one byte; reject impossible counts before looping
		if arg > uint64(len(data)-off) || arg*uint64(per) > uint64(len(data)-off) {
			return off, errMalformed
		}
		for i := 0; i < int(arg)*per; i++ {
			var err error
			start := off
			if off, err = walkItem(data, off, depth, r, false); err != nil {
				return off, err
			}
			if major == 5 && i%2 == 0 {
				noteKey(keys, data[start:off], r)
			}
		}
		return off, nil
	case 6:
		if ai == 31 {
			return off, errMalformed
		}
		r.tag = true
		depth++
		if depth > r.maxDepth {
			r.maxDepth = depth
		}
		return walkItem(data, off, depth, r, false)
	case 7:
		if ai == 31 {
			// a break outside an indefinite-length container is malformed;
			// inside one, the container loops above consume it themselves
			_ = inIndef
			return off, errMalformed
		}
		return off, nil
	}
	return off, errMalformed
}

func noteKey(keys map[string]bool, raw []byte, r *walkResult) {
	id, ok := keyID(raw)
	if !ok {
		return
	}
	if keys[id] {
		r.dupKey = true
	}
	keys[id] = true
}

// keyID normalises a map key's encoding to its value for the kinds where
// "equal value" is unambiguous: unsigned and negative integers (any argument
// width, so 0x01 and 0x18 0x01 are the same key) and definite-length byte
// and text strings. Anything else (floats, simple values, composites, tags,
// indefinite strings) returns ok=false and is never counted as a duplicate.
func keyID(raw []byte) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	major, ai := raw[0]>>5, raw[0]&0x1f
	hdr := 1
	switch {
	case ai < 24:
	case ai == 24:
		hdr = 2
	case ai == 25:
		hdr = 3
	case ai == 26:
		hdr = 5
	case ai == 27:
		hdr = 9
	default:
		return "", false
	}
	var arg uint64
	if ai < 24 {
		arg = uint64(ai)
	} else {
		for _, b := range raw[1:hdr] {
			arg = arg<<8 | uint64(b)
		}
	}
	switch major {
	case 0:
		return "u:" + strconv.FormatUint(arg, 10), true
	case 1:
		return "n:" + strconv.FormatUint(arg, 10), true
	case 2:
		return "b:" + string(raw[hdr:]), true
	case 3:
		return "t:" + string(raw[hdr:]), true
	}
	return "", false
}
