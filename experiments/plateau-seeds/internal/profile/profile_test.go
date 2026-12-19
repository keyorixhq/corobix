package profile

import (
	"strings"
	"testing"
)

func TestParseMergesAndSorts(t *testing.T) {
	in := "mode: count\n" +
		"a/b.go:10.2,11.3 2 0\n" +
		"a/b.go:3.1,4.2 1 5\n" +
		"a/b.go:10.2,11.3 2 4\n"
	bl, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(bl) != 2 || bl[0].StartLine != 3 || bl[1].Count != 4 || !bl[1].Covered() || bl[1].NumStmt != 2 {
		t.Fatalf("got %+v", bl)
	}
}

func TestParseRejects(t *testing.T) {
	for name, in := range map[string]string{
		"empty":     "",
		"no header": "a.go:1.1,2.2 1 1\n",
		"garbage":   "mode: set\nnot a block\n",
		"inverted":  "mode: set\na.go:5.1,4.2 1 1\n",
		"negative":  "mode: set\na.go:1.1,2.2 1 -1\n",
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}
