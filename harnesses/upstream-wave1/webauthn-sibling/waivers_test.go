package webauthnsibling

import "os"

// waiversOff reports WAVE1_NO_WAIVERS=1: every known-difference waiver in this
// harness is disabled so the raw oracle fires on the waived class again.
func waiversOff() bool { return os.Getenv("WAVE1_NO_WAIVERS") == "1" }
