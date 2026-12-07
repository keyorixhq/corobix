package fuzzconf

import (
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	c, err := Parse(strings.NewReader(`# fuzz.conf
export MODULE_DIR="/srv/mod"
DEFAULT_FUZZTIME=30s   # per target
CRASH_MODE=local
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.ModuleDir != "/srv/mod" || c.FuzzTime != 30*time.Second || len(c.Ignored) != 0 {
		t.Fatalf("%+v", c)
	}
}

func TestShellExpansionIsIgnoredNotRun(t *testing.T) {
	c, _ := Parse(strings.NewReader("MODULE_DIR=$HOME/mod\nDEFAULT_FUZZTIME=\"$(touch /tmp/x)\"\n"))
	if c.ModuleDir != "" || c.FuzzTime != 0 {
		t.Fatalf("expanded value was used: %+v", c)
	}
	if len(c.Ignored) != 2 {
		t.Fatalf("ignored: %v", c.Ignored)
	}
}

func TestSecondsAndBadValue(t *testing.T) {
	c, _ := Parse(strings.NewReader("DEFAULT_FUZZTIME=45\n"))
	if c.FuzzTime != 45*time.Second {
		t.Fatalf("%v", c.FuzzTime)
	}
	c, _ = Parse(strings.NewReader("DEFAULT_FUZZTIME=soon\n"))
	if c.FuzzTime != 0 || c.BadFuzzTime != "soon" {
		t.Fatalf("%+v", c)
	}
}
