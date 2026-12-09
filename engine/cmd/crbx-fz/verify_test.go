package main

import (
	"testing"

	"github.com/keyorixhq/corobix/engine/confirm"
)

func TestRelationOf(t *testing.T) {
	c, n, i, f := confirm.Confirmed, confirm.NotConfirmed, confirm.Inconclusive, confirm.Failed
	cases := []struct{ here, there, want string }{
		{c, c, relBoth},
		{"fails", "fails", relBoth},
		{c, n, relOnlyHere},
		{"fails", "passes", relOnlyHere},
		{n, c, relOnlyThere},
		{n, n, relNeither},
		{c, i, relUnknown},
		{c, f, relUnknown},
		{i, c, relUnknown},
	}
	for _, x := range cases {
		if got := relationOf(x.here, x.there); got != x.want {
			t.Errorf("relationOf(%s, %s) = %s, want %s", x.here, x.there, got, x.want)
		}
	}
}

func TestVersions(t *testing.T) {
	a, _ := parseVer("v0.45.0")
	b, _ := parseVer("v0.63.0")
	pre, _ := parseVer("v0.63.0-rc1")
	if !a.less(b) || b.less(a) {
		t.Error("v0.45.0 should sort below v0.63.0")
	}
	if !pre.less(b) {
		t.Error("a pre-release sorts below its release")
	}
	if _, ok := parseVer("v0.0.0-20190404232315-eb5bcb51f2a3"); !ok {
		t.Error("a pseudo-version should parse")
	}
	if _, ok := parseVer("master"); ok {
		t.Error("master is not a version")
	}
	if got := escapeModule("github.com/Azure/azure-sdk"); got != "github.com/!azure/azure-sdk" {
		t.Errorf("escapeModule = %s", got)
	}
}
