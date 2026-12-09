//go:build covdemo

// Package cover is a small example of what `go test -fuzz` cannot do alone:
// guide an input search with coverage of the C code.
//
// The C files are compiled with -fsanitize-coverage=trace-pc-guard. cov.c
// defines the two compiler hooks and keeps an edge table; Go reads it after
// each call. Search keeps any input that reaches a new C edge and mutates from
// it. This works with plain clang (Apple clang included) and needs no libFuzzer,
// which Apple clang does not ship. For a real fuzzer run on Linux, link the C
// code with -fsanitize=fuzzer and expose it to libFuzzer, see docs/RECIPES.md.
package cover

/*
#cgo CFLAGS: -O0 -fsanitize-coverage=trace-pc-guard
#include <stdint.h>
void cov_reset(void);
uint32_t cov_count(void);
uint32_t cov_total(void);
void cov_copy(uint8_t *out);
int cov_target(const unsigned char *d, unsigned long n);
*/
import "C"

import (
	"math/rand"
	"unsafe"
)

// Run calls the C target on data and returns its result.
func Run(data []byte) int {
	if len(data) == 0 {
		return int(C.cov_target(nil, 0))
	}
	return int(C.cov_target((*C.uchar)(unsafe.Pointer(&data[0])), C.ulong(len(data))))
}

// Edges runs the target once and returns the set of C edges it reached.
func Edges(data []byte) (result int, edges []byte) {
	C.cov_reset()
	result = Run(data)
	edges = make([]byte, int(C.cov_total()))
	if len(edges) > 0 {
		C.cov_copy((*C.uint8_t)(unsafe.Pointer(&edges[0])))
	}
	return result, edges
}

// Found is the target's "bug" return value.
const Found = 99

// Search looks for an input that makes the target return Found. If guided is
// true it keeps inputs that reach new C edges; if false it only tries fresh
// random inputs (the control). It returns the number of executions used, or -1
// if the budget ran out.
func Search(seed int64, budget int, guided bool) (execs int, input []byte) {
	rng := rand.New(rand.NewSource(seed))
	corpus := [][]byte{make([]byte, 8)}
	seen := map[int]bool{}
	for execs = 1; execs <= budget; execs++ {
		var in []byte
		if guided {
			in = append([]byte(nil), corpus[rng.Intn(len(corpus))]...)
			for k := 0; k < 1+rng.Intn(2); k++ {
				in[rng.Intn(len(in))] = byte(rng.Intn(256))
			}
		} else {
			in = make([]byte, 8)
			rng.Read(in)
		}
		res, edges := Edges(in)
		if res == Found {
			return execs, in
		}
		if guided {
			fresh := false
			for i, e := range edges {
				if e != 0 && !seen[i] {
					seen[i] = true
					fresh = true
				}
			}
			if fresh {
				corpus = append(corpus, in)
			}
		}
	}
	return -1, nil
}
