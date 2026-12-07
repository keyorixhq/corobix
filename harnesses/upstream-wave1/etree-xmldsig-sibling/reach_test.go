package siblingwave1

import "os"

// Reach accounting, off by default. With WAVE1_REACH=<file>, every fuzz
// execution appends one byte naming how far it got, so a clean run can be
// told apart from a vacuous one (oracle never reached). Fuzz workers are
// separate processes; O_APPEND single-byte writes keep them from clobbering
// each other. Count with: tr -cd X <file> | wc -c, per stage byte.
//
//	p  doc did not parse / too large
//	n  doc parses but is not namespace-well-formed (undeclared prefix)
//	b  signed baseline did not verify after reparse (out of scope)
//	m  mutation produced an unparseable document
//	a  oracle ran, mutated document accepted
//	r  oracle ran, mutated document rejected
var reachFile *os.File

func init() {
	if p := os.Getenv("WAVE1_REACH"); p != "" {
		f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err == nil {
			reachFile = f
		}
	}
}

func reach(stage byte) {
	if reachFile != nil {
		_, _ = reachFile.Write([]byte{stage})
	}
}
