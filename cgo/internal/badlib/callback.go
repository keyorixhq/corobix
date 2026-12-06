package badlib

/*
#include "badlib.h"
extern int goBadlibCallback(int);
static int call_it(int x) { return bl_with_callback_bad(goBadlibCallback, x); }
static int reenter_it(int d) { return bl_reenter(goBadlibCallback, d); }
*/
import "C"

// Hook is called from C. Tests replace it.
var Hook = func(int) int { return 0 }

// Safe makes the callback recover Hook's panics itself and return -1, so no
// panic unwinds through the C frame (the fixed twin of the planted bug).
var Safe bool

//export goBadlibCallback
func goBadlibCallback(x C.int) (r C.int) {
	if Safe {
		defer func() {
			if recover() != nil {
				r = -1
			}
		}()
	}
	return C.int(Hook(int(x)))
}

// WithCallback acquires a C resource, calls Hook from C, releases afterwards.
// If Hook panics the release is skipped (planted bug).
func WithCallback(x int) int { return int(C.call_it(C.int(x))) }

// Reenter calls Hook from C with decreasing depth; Hook may call Reenter again.
func Reenter(depth int) int { return int(C.reenter_it(C.int(depth))) }
