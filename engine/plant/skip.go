package plant

import "os"

// skipReason says why a defect is not run, or "". What the engine cannot run is first,
// then the order of oracle-health.sh: heavy, then what the defect requires. The reason
// names a variable, never its value.
func (r *runner) skipReason(d Defect) string {
	if d.Unsupported != "" {
		return d.Unsupported
	}
	if d.Heavy && !r.o.Heavy {
		return "heavy entry, pass --heavy"
	}
	getenv := r.o.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	for _, need := range d.Requires {
		v, ok := r.o.RequireEnv[need]
		switch {
		case !ok:
			return "requires " + need + ": no --require-env " + need + "=VAR given"
		case getenv(v) == "":
			return "requires " + need + ": set " + v
		}
	}
	return ""
}

// applyKnownBlind turns the result of a known-blind defect into what the list
// says: a survivor is known-blind (not a failure), a kill stays a kill and is
// flagged so the entry can leave the list.
func applyKnownBlind(res Result) Result {
	if res.Defect.KnownBlind == "" {
		return res
	}
	text := cleanField(res.Defect.KnownBlind)
	switch {
	case res.Outcome == Survived:
		res.Outcome, res.Detail = KnownBlind, "open finding "+text
	case res.Outcome == KilledBySeeds || res.Outcome == KilledByFuzz:
		res.BlindFixed = true
		res.Detail = "known-blind but killed: remove it from the known-blind list (" + text + ")"
	}
	return res
}

// Bad is the number of things that fail a seeds or entries run, as the "bad"
// verdicts of oracle-health.sh: a red control (once, for a shared control),
// and per defect a survivor that is not known-blind, a wrong marker, a
// harness-error (stale or broken plant), a red per-entry control and a
// known-blind defect that is killed now. Skips and known-blind survivors are
// not bad.
func (r Report) Bad() int {
	if r.ControlResult != "" && r.ControlResult != ControlOK {
		return 1
	}
	n := 0
	for _, x := range r.Results {
		switch x.Outcome {
		case Survived, WrongMarker, HarnessError, ControlFailed:
			n++
		case KilledBySeeds, KilledByFuzz:
			if x.BlindFixed {
				n++
			}
		}
	}
	return n
}

// Counts is the number of results per outcome word.
func (r Report) Counts() map[string]int {
	c := map[string]int{}
	for _, x := range r.Results {
		c[x.Outcome]++
	}
	return c
}
