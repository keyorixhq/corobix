package mongoscramwave1

import "os"

// Reach accounting, off by default (same convention as goxmldsig's). With
// WAVE1_REACH=<file>, each FuzzMongoSCRAMHostileServer execution appends one
// byte:
//
//	k  plan skipped (oversized, or raw i= above maxIters)
//	1  failed before the client-final step (stub saw only saslStart)
//	2  failed after the client sent its proof (PBKDF2 ran; signature/final stage)
//	s  authenticated (server proved the key)
//
// A clean run with no 's' never exercised the accept branch of the oracle;
// with no '2' it never reached signature verification.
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
