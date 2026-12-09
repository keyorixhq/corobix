#!/usr/bin/env python3
"""Mutation generator + classifier for the mutation-testing campaign.

Given (file, line), mechanically re-derives which of the 5 operators apply
(same semantics the manual enumeration used) and, for a specific requested
operator, produces the mutated line/function text. Pure text-level mutation
(we already have exact line numbers from source review) -- no AST rewrite
needed, kept deliberately simple and auditable.

Usage:
  mutate.py classify <file>          -- print applicable operators per line (for lines given on stdin)
  mutate.py apply <file> <line> <op> -- print mutated file content to stdout
"""
import sys
import re

CMP_OPS = ["<=", ">=", "==", "!=", "<", ">"]
FLIP = {"<": ">=", "<=": ">", ">": "<=", ">=": "<", "==": "!=", "!=": "=="}


def find_first_cmp(line):
    # find earliest-occurring comparison operator, longest-match-first at each position
    best = None
    for i in range(len(line)):
        for op in CMP_OPS:
            if line[i:i+len(op)] == op:
                # avoid matching '=' inside ':=' or '<-' channel op
                if op in ("<", ">") and i > 0 and line[i-1] in "=!<>-":
                    continue
                if best is None or i < best[0]:
                    best = (i, op)
                break
    return best


def flip_comparison(line):
    found = find_first_cmp(line)
    if not found:
        return None
    i, op = found
    return line[:i] + FLIP[op] + line[i+len(op):]


def negate_condition(line):
    m = re.match(r'^(\s*)if\s+(.*)\{(\s*)$', line)
    if not m:
        return None
    indent, cond, trail = m.groups()
    cond = cond.rstrip()
    if ";" in cond:
        # has an init statement: if init; realcond {
        init, real = cond.rsplit(";", 1)
        real = real.strip()
        new_cond = f"{init}; !({real})"
    else:
        new_cond = f"!({cond})"
    return f"{indent}if {new_cond} {{{trail}"


def drop_err_guard(line):
    # neutralize "err != nil" (or "xerr != nil" etc.) condition on this line to false
    if "!= nil" not in line or "if " not in line:
        return None
    new = re.sub(r'\b(\w*[Ee]rr\w*)\s*!=\s*nil\b', 'false', line, count=1)
    if new == line:
        return None
    return new


INT_RE = re.compile(r'(?<![\w.])(\d+)(?![\w.])')


def off_by_one(line):
    # bump the first standalone integer literal appearing near a comparison
    if not find_first_cmp(line):
        return None
    m = INT_RE.search(line)
    if not m:
        return None
    val = int(m.group(1))
    newval = val + 1
    return line[:m.start()] + str(newval) + line[m.end():]


def bool_return_to_constant(lines, sig_line_idx, constant="true"):
    """lines: list of file lines (0-indexed). sig_line_idx: 0-indexed line of `func ... bool {`.
    Replace every top-level `return <expr>` inside the function body with `return <constant>`.
    Returns new list of lines, or None if body end not found within 400 lines."""
    depth = 0
    started = False
    out = list(lines)
    for i in range(sig_line_idx, min(sig_line_idx + 400, len(lines))):
        depth += lines[i].count("{") - lines[i].count("}")
        if lines[i].count("{") > 0:
            started = True
        if started and i > sig_line_idx:
            raw = lines[i]
            eol = "\n" if raw.endswith("\n") else ""
            body = raw[:-1] if eol else raw
            m = re.match(r'^(\s*)return\b.*$', body)
            if m and depth >= 1:
                out[i] = f"{m.group(1)}return {constant}{eol}"
        if started and depth == 0:
            return out
    return None


def classify(line):
    ops = []
    if find_first_cmp(line):
        ops.append("comparison-flip")
    if re.match(r'^\s*if\s+.*\{\s*$', line):
        ops.append("negate-condition")
    if drop_err_guard(line):
        ops.append("drop-err-guard")
    if off_by_one(line):
        ops.append("off-by-one")
    if re.search(r'\bbool\s*\{?\s*$', line) and "func" in line:
        ops.append("bool-return-to-constant-true")
        ops.append("bool-return-to-constant-false")
    return ops


def main():
    mode = sys.argv[1]
    if mode == "classify":
        path = sys.argv[2]
        with open(path) as f:
            lines = f.readlines()
        for lineno in [int(x) for x in sys.stdin.read().split()]:
            l = lines[lineno-1].rstrip("\n")
            print(f"{lineno}\t{','.join(classify(l)) or 'NONE'}")
    elif mode == "apply":
        path = sys.argv[2]
        lineno = int(sys.argv[3])
        op = sys.argv[4]
        with open(path) as f:
            lines = f.readlines()
        idx = lineno - 1
        line = lines[idx].rstrip("\n")
        eol = lines[idx][len(line):]
        if op == "comparison-flip":
            new = flip_comparison(line)
        elif op == "negate-condition":
            new = negate_condition(line)
        elif op == "drop-err-guard":
            new = drop_err_guard(line)
        elif op == "off-by-one":
            new = off_by_one(line)
        elif op in ("bool-return-to-constant-true", "bool-return-to-constant-false"):
            constant = "true" if op.endswith("true") else "false"
            newlines = bool_return_to_constant(lines, idx, constant)
            if newlines is None:
                sys.exit(3)
            sys.stdout.write("".join(newlines))
            return
        else:
            sys.exit(2)
        if new is None:
            sys.exit(3)
        lines[idx] = new + eol
        sys.stdout.write("".join(lines))
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
