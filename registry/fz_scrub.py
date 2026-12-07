"""Scrubbing, failure classification and signatures for go test output.

Standard library only. Nothing here keeps input bytes: output is scrubbed first and
only the class, subtype and `package.Function` frame names are derived from it.
"""
import hashlib, re

MAXLINE = 160
_FUZZ_HDR = re.compile(r"^\s*go test fuzz v1")
# A quoted literal, a hex-escaped byte or a []byte/string conversion may carry input data.
_LITERAL = re.compile(r'"[^"]*"|`[^`]*`|\\x[0-9a-fA-F]{2}|\[\]byte\(|string\(')


# Short hex tokens (0xfc, 0x54) in free-form log text can describe input bytes. They are
# kept only in stack-trace lines, where they are call arguments, addresses or offsets.
_HEXTOK = re.compile(r"\b0x[0-9a-fA-F]{1,2}\b")
_FRAME_FUNC = re.compile(r"^[\w./*()\[\]@-]+\(.*\)$")
_FRAME_FILE = re.compile(r"^\t/\S+\.go:\d+( \+0x[0-9a-fA-F]+)?$")


def scrub(text):
    """Drop lines that may contain input content and truncate the rest to 160 chars."""
    out = []
    for ln in text.splitlines():
        if _FUZZ_HDR.match(ln) or _LITERAL.search(ln):
            continue
        if _HEXTOK.search(ln) and not (_FRAME_FUNC.match(ln) or _FRAME_FILE.match(ln)):
            continue
        out.append(ln[:MAXLINE])
    return "\n".join(out)


def classify(scrubbed):
    """Return (class, subtype) from SCRUBBED go test output."""
    t = scrubbed
    if re.search(r"BOUNDED-WORK:|amplification regression", t):
        return "bounded-allocation", ""
    if re.search(r"possible amplification or hang|test timed out|all goroutines are asleep|exceeded \d", t):
        return "timeout", ""
    if re.search(r"\[build failed\]|\[setup failed\]|cannot find (package|module)|no Go files|"
                 r"go: (downloading|updates to go\.mod|errors parsing)|undefined: |missing go\.sum", t):
        return "harness-error", ""
    # Harnesses often recover and re-report ("panic with ...: runtime error: ..."), so the
    # `panic:` prefix is not required for the runtime-error forms.
    if re.search(r"runtime error: invalid memory address or nil pointer dereference", t):
        return "panic", "nil-dereference"
    if re.search(r"runtime error: (index out of range|slice bounds out of range)", t):
        return "panic", "index-slice-out-of-range"
    if re.search(r"runtime error", t):
        return "panic", "runtime-error"
    if re.search(r"^panic:|\bpanic with\b|\n\s*panic\(", t):
        return "panic", "other"
    if re.search(r"^\s*(--- FAIL|FAIL\b)", t, re.M) and re.search(r"_test\.go:\d+:|\.go:\d+:", t):
        return "oracle", ""
    return "unknown", ""


_VER = re.compile(r"@v[0-9][^/\s()]*")
_FUNC_SUFFIX = re.compile(r"(\.func\d+(\.\d+)*|\.gowrap\d+)+$")
_GENERIC = re.compile(r"\[\.\.\.\]|\[[^\]]*\]")


def _funcname(line):
    s = re.sub(r"\((?:\.\.\.|[^()]*)\)$", "", line.strip())
    s = _VER.sub("", s)
    s = _GENERIC.sub("", s)
    s = _FUNC_SUFFIX.sub("", s)
    return s


def frames(scrubbed, harness_module="", skip_files=()):
    """Return ordered `package.Function` names from the first goroutine, skipping
    runtime/testing frames, the harness module and frames located in test files."""
    lines = scrubbed.splitlines()
    out, in_g, i = [], False, 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("goroutine "):
            if in_g:
                break
            in_g = True
        elif in_g and ln and not ln[0].isspace() and not ln.startswith("created by") \
                and ln.rstrip().endswith(")") and i + 1 < len(lines) and ".go:" in lines[i + 1]:
            fn = _funcname(ln)
            src = lines[i + 1].strip().split(" ")[0].rsplit(":", 1)[0]
            skip = (fn.startswith(("runtime.", "testing.", "testing/", "reflect.", "panic")) or fn == "panic"
                    or (harness_module and fn.startswith(harness_module + "."))
                    or src.endswith("_test.go") or any(src.endswith(s) for s in skip_files))
            if not skip and fn:
                out.append(fn)
            i += 1
        i += 1
    return out


def signature(scrubbed, fuzz_func="", harness_module="", skip_files=()):
    """Return (full_hex, cls, subtype, frames[:3]). Frameless failures fall back to the
    Fuzz function name so unrelated oracle failures do not collapse together."""
    cls, sub = classify(scrubbed)
    fr = frames(scrubbed, harness_module, skip_files)[:3]
    basis = "|".join([cls, sub] + (fr if fr else ["fn:" + fuzz_func]))
    return hashlib.sha256(basis.encode()).hexdigest(), cls, sub, fr
