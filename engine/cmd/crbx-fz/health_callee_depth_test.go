package main

import (
	"bytes"
	"strings"
	"testing"
)

// A depth outside 1..4 is a usage error before anything is discovered or run.
func TestHealthCalleeDepthOutOfRange(t *testing.T) {
	for _, bad := range []string{"0", "-1", "5", "99"} {
		var out, errb bytes.Buffer
		if rc := cmdHealth([]string{"--callee-depth", bad, "--target", "x"}, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "--callee-depth") {
			t.Errorf("--callee-depth %s: rc=%d stderr=%q", bad, rc, errb.String())
		}
	}
}
