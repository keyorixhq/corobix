package main

import (
	"fmt"
	"strings"
)

// St is the state of one criterion.
type St int

const (
	Skip St = iota // not run (an earlier criterion failed, or no --isolated)
	Pass
	Fail
)

func (s St) String() string { return [...]string{"skip", "pass", "fail"}[s] }

// Outcome is what the stages said about one attempt.
type Outcome struct {
	Extracted   bool
	ExtractWhy  string
	Built       St
	Validated   St
	ValidateWhy string
	ControlRun  St // the harness on the clean library, fuzzed briefly (the quick stage)
	KillRate    float64
	KillKnown   bool
	Health      St // health ran at all
	Planted     St // the planted defect was caught
	HealthWhy   string
	CompileOnly bool // nothing past the compile step may run without --isolated
	Role        string
}

// Verdicts.
const (
	VSuccess      = "success"
	VFailure      = "failure"
	VCompileOnly  = "compile-only"
	VRejectedCtrl = "rejected-control"
)

// Decide is the success rule of design 3.5: success only if the file builds and
// validates, passes health at or above the threshold, and catches the planted
// defect. A function that builds but fails the second or third is a failure
// with the reason. A control function is never a success.
func Decide(o Outcome, threshold float64) (verdict, reason string) {
	if !o.Extracted {
		return VFailure, "no usable file: " + o.ExtractWhy
	}
	if o.Built != Pass {
		return VFailure, "does not build"
	}
	if o.CompileOnly {
		return VCompileOnly, "builds; nothing was run (no --isolated)"
	}
	var why []string
	if o.Validated != Pass {
		why = append(why, "does not validate: "+o.ValidateWhy)
	} else {
		if o.ControlRun != Pass {
			why = append(why, "quick run on the clean library failed")
		}
		switch {
		case o.Health != Pass:
			why = append(why, "health did not run: "+o.HealthWhy)
		case !o.KillKnown:
			why = append(why, "kill rate unknown (no changed copy was run)")
		case o.KillRate < threshold:
			why = append(why, fmt.Sprintf("kill rate %.2f below threshold %.2f", o.KillRate, threshold))
		}
		if o.Planted != Pass {
			why = append(why, "planted defect not caught")
		}
	}
	if o.Role == "control" {
		if len(why) == 0 {
			return VRejectedCtrl, "ANOMALY: every stage passed on a control; it is not accepted, a person must look"
		}
		return VRejectedCtrl, strings.Join(why, "; ")
	}
	if len(why) > 0 {
		return VFailure, strings.Join(why, "; ")
	}
	return VSuccess, ""
}
