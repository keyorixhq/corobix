package synth

import "testing"

func TestDecode(t *testing.T) {
	for in, want := range map[string]string{
		"a":         "short",
		"ab":        "no-magic",
		"\x7f\x01":  "one",
		"\x7f\x02":  "two-or-three",
		"\x7f\x09x": "other",
	} {
		if got := Decode([]byte(in)); got != want {
			t.Fatalf("Decode(%q)=%q want %q", in, got, want)
		}
	}
}

func TestChecked(t *testing.T) {
	if Checked(0, 3) != -1 {
		t.Fatal("bad sum must be rejected")
	}
}
