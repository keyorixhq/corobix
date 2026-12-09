package target

import "testing"

func TestIsInternalPath(t *testing.T) {
	for p, want := range map[string]bool{
		"github.com/BurntSushi/toml/internal/tag": true,
		"github.com/x/y/internal":                 true,
		"internal/foo":                            true,
		"internal":                                true,
		"github.com/x/y":                          false,
		"github.com/x/internals":                  false,
		"github.com/x/myinternal/z":               false,
	} {
		if got := IsInternalPath(p); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
}
