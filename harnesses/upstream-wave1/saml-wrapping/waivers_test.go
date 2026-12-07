package samlwrap

import "os"

// waiversOff reports WAVE1_NO_WAIVERS=1: every known-finding waiver in this
// package is bypassed so a saved input shows whether a waiver is what hides it
// (fz.py intake --wave1 replays with and without). There are no waivers at the
// time of writing (see known_test.go); the switch exists so the replay
// convention is uniform across harnesses.
func waiversOff() bool { return os.Getenv("WAVE1_NO_WAIVERS") == "1" }
