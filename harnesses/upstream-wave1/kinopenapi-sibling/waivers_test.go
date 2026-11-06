package kinsibling

import "os"

// waiversOff reports WAVE1_NO_WAIVERS=1: every known-difference waiver in this
// package is bypassed so a saved input shows whether a waiver is what hides it.
func waiversOff() bool { return os.Getenv("WAVE1_NO_WAIVERS") == "1" }
