#!/usr/bin/env python3
"""marker_hit.py <coverprofile> <reach_marker file:line>  ->  prints HIT or MISS (exit 0 / 1).

Reads a Go coverprofile (set/count/atomic mode), pure text parsing, runs no test and no harness.
A marker counts as reached when a profile block whose file path ends with the marker's file
contains the marker line and has a count > 0. The marker is the first line the fix changes at
the vulnerable commit (see set.tsv, column reach_marker); a block that only contains the line
is a coarse signal (the block may stop before the exact line executes), so the result is
"block containing the marker line was executed".

Self-test (no files needed): python3 -I marker_hit.py --selftest
"""
import re, sys

BLOCK = re.compile(r"^(?P<file>[^:]+):(?P<sl>\d+)\.\d+,(?P<el>\d+)\.\d+ \d+ (?P<n>\d+)$")


def hit(profile_text, marker):
    f, _, ln = marker.rpartition(":")
    line = int(ln)
    seen_block = False
    for raw in profile_text.splitlines():
        m = BLOCK.match(raw.strip())
        if not m or not m["file"].endswith("/" + f) and m["file"] != f:
            continue
        if int(m["sl"]) <= line <= int(m["el"]):
            seen_block = True
            if int(m["n"]) > 0:
                return "HIT"
    return "MISS" if seen_block else "NOBLOCK"  # NOBLOCK: line not in any instrumented block (wrong package in -coverpkg?)


def selftest():
    prof = "mode: set\nexample.org/x/internal/a/b.go:10.2,14.3 3 1\nexample.org/x/internal/a/b.go:20.2,22.3 1 0\n"
    assert hit(prof, "internal/a/b.go:12") == "HIT"
    assert hit(prof, "internal/a/b.go:21") == "MISS"
    assert hit(prof, "internal/a/c.go:21") == "NOBLOCK"
    print("selftest ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest(); sys.exit(0)
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    r = hit(open(sys.argv[1]).read(), sys.argv[2])
    print(r)
    sys.exit(0 if r == "HIT" else 1)
