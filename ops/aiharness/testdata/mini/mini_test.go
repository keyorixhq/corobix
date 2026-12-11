package mini

import "testing"

func TestParseCounts(t *testing.T) {
	n, err := Parse([]byte("banana"), Limits{})
	if err != nil || n != 3 {
		t.Fatal(n, err)
	}
}

func TestOther(t *testing.T) {
	_ = Label()
}
