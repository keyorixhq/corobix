package main

import (
	"strings"
	"testing"
)

func good() Outcome {
	return Outcome{Extracted: true, Built: Pass, Validated: Pass, ControlRun: Pass, Health: Pass, KillKnown: true, KillRate: 0.8, Planted: Pass, Role: "target"}
}

func TestDecide(t *testing.T) {
	type c struct {
		name    string
		mut     func(*Outcome)
		verdict string
		reason  string
	}
	for _, x := range []c{
		{"all green", func(o *Outcome) {}, VSuccess, ""},
		{"at threshold", func(o *Outcome) { o.KillRate = 0.5 }, VSuccess, ""},
		{"no file", func(o *Outcome) { o.Extracted, o.ExtractWhy = false, "two blocks" }, VFailure, "two blocks"},
		{"no build", func(o *Outcome) { o.Built = Fail }, VFailure, "does not build"},
		{"compile only", func(o *Outcome) { o.CompileOnly = true }, VCompileOnly, "no --isolated"},
		{"not valid", func(o *Outcome) { o.Validated, o.ValidateWhy = Fail, "a seed fails" }, VFailure, "does not validate"},
		{"low kill rate", func(o *Outcome) { o.KillRate = 0.49 }, VFailure, "below threshold"},
		{"kill unknown", func(o *Outcome) { o.KillKnown = false }, VFailure, "unknown"},
		{"planted missed", func(o *Outcome) { o.Planted = Fail }, VFailure, "planted defect not caught"},
		{"clean run fails", func(o *Outcome) { o.ControlRun = Fail }, VFailure, "quick"},
		{"builds, fails 2 and 3", func(o *Outcome) { o.KillRate = 0; o.Planted = Fail }, VFailure, "0.50; planted defect"},
		{"control all green", func(o *Outcome) { o.Role = "control" }, VRejectedCtrl, "ANOMALY"},
		{"control failing", func(o *Outcome) { o.Role = "control"; o.Planted = Fail }, VRejectedCtrl, "planted"},
	} {
		o := good()
		x.mut(&o)
		v, r := Decide(o, 0.5)
		if v != x.verdict || !strings.Contains(r, x.reason) {
			t.Errorf("%s: %s / %s", x.name, v, r)
		}
		if o.Role == "control" && v == VSuccess {
			t.Errorf("%s: a control was accepted", x.name)
		}
	}
}
