package jsonschemawave1

import "os"

// Skip accounting for the jsonschema-go-1 pre-check, off by default. With
// WAVE1_REACH=<file>, each execution of a google/jsonschema-go target appends
// one byte, so every run can report how much input the filter swallowed:
//
//	L  skipped: non-consuming $ref loop (known finding jsonschema-go-1)
//	U  not analysable by the pre-check (anchors, nested $id, dynamic or
//	   non-local refs): NOT skipped, ran through jsonschema-go
//	G  analysable, no loop: ran through jsonschema-go
//
// The skip rate is L / (L+U+G).
var reachFile *os.File

func init() {
	if p := os.Getenv("WAVE1_REACH"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			reachFile = f
		}
	}
}

func reach(stage byte) {
	if reachFile != nil {
		_, _ = reachFile.Write([]byte{stage})
	}
}

// googleAllowed applies the jsonschema-go-1 pre-check and records the outcome.
func googleAllowed(schema []byte) bool {
	loop, analyzable := nonConsumingRefLoop(schema)
	switch {
	case loop:
		reach('L')
		return false
	case !analyzable:
		reach('U')
	default:
		reach('G')
	}
	return true
}
