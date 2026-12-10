package harness

// Shape numbers the form of the generated harnesses. It is written into every
// generated file ("// Harness shape: N") and reported by quick, so a result can
// always be tied to the form of harness that produced it. Two runs with
// different shapes are not like for like for the targets whose harness changed.
//
// Bump it, and add a line below, whenever a change makes the generator write
// different code for a target that already had a harness.
//
//	1  benchmark runs 1 and 2 (2026-12-09 and earlier): a method whose receiver is built
//	   from the input took a length-prefixed chunk (at most 65535 bytes) as soon as it
//	   had any parameter; the cost check judged the starting inputs too.
//	2  the receiver gets all of the input when no other parameter reads it (anyptr, nil,
//	   ctx, func); the cost check does not judge starting inputs (it reports them
//	   separately, as seed_cost, and the target is still fuzzed).
//	3  the out-of-memory guard collects once before it decides, so garbage that the
//	   collector has not swept yet no longer counts as heap in use.
const Shape = 3
