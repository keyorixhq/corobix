package repro

import "fmt"

// FindingClass is the class of finding for the closing rule.
type FindingClass string

// Classes of finding. Protocol and Timing are the "network protocol or timing" class of
// contract section 4: code with goroutines, deadlines, connection reuse, reply parsing.
const (
	ClassProtocol FindingClass = "protocol"
	ClassTiming   FindingClass = "timing"
	ClassOther    FindingClass = "other"
)

// MinStarvedRuns is the least number of starved runs per function (contract section 8,
// decision 3): 300 runs bound the failure rate at 1%.
const MinStarvedRuns = 300

// CanClose says whether a finding of this class may be closed (as false-positive or
// handled-elsewhere) on this verdict, and why not. Contract section 8, decision 1: a protocol
// or timing finding is not closed on a verdict without cold-input and starved (and decision 3:
// at least 300 starved runs). Any finding with a failure in any mode stays open. A legacy
// record never closes anything new.
func CanClose(class FindingClass, v Verdict) (bool, string) {
	if err := v.Validate(); err != nil {
		return false, "the verdict is not valid: " + err.Error()
	}
	switch v.Kind {
	case NotReproduced:
	case LegacyKind:
		return false, "a legacy record has no runs and modes: replay it under the contract first"
	default:
		return false, fmt.Sprintf("the input fails in at least one mode (%s): the finding stays open", v.Kind)
	}
	if class == ClassProtocol || class == ClassTiming {
		var cold, starved int
		for _, s := range v.Modes {
			switch s.Mode {
			case ColdInput:
				cold += s.Runs
			case Starved:
				starved += s.Runs
			}
		}
		if cold == 0 {
			return false, "a protocol or timing finding needs a cold-input replay before it can be closed"
		}
		if starved == 0 {
			return false, "a protocol or timing finding needs a starved replay before it can be closed"
		}
		if starved < MinStarvedRuns {
			return false, fmt.Sprintf("a protocol or timing finding needs at least %d starved runs (bound 1%%), got %d", MinStarvedRuns, starved)
		}
	}
	return true, ""
}

// CanCloseAll closes a finding on all its inputs: every verdict must allow it, and there
// must be at least one.
func CanCloseAll(class FindingClass, vs []Verdict) (bool, string) {
	if len(vs) == 0 {
		return false, "no verdict"
	}
	for _, v := range vs {
		if ok, why := CanClose(class, v); !ok {
			return false, why
		}
	}
	return true, ""
}
