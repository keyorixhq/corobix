package fixture

import "testing"

func TestRecordsBasic(t *testing.T) {
	got := Records([]byte("\x02ab\x01c"))
	if len(got) != 2 || string(got[0]) != "ab" || string(got[1]) != "c" {
		t.Fatalf("got %q", got)
	}
}

// A record that exactly fills the input is complete.
func TestRecordsExactFit(t *testing.T) {
	got := Records([]byte("\x02ab"))
	if len(got) != 1 || string(got[0]) != "ab" {
		t.Fatalf("got %q", got)
	}
}
