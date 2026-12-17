package jsonschemawave1

import "os"

// Skip accounting for the non-consuming $ref loop pre-check (differential
// target only), off by default. With
// WAVE1_REACH=<file>, each execution of a google/jsonschema-go target appends
// one byte, so every run can report how much input the filter swallowed:
//
//	L  skipped: non-consuming $ref loop (known difference: google errors, santhosh accepts)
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

// googleAllowed applies the non-consuming $ref loop pre-check and records the
// outcome. Only the differential target calls it.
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
