"""fz.py wave-1 triage helpers: canaries, intake --wave1, shapes, waiver-checklist.

Standard library only. Report only: nothing here writes the registry. No network access
(go runs with GOPROXY=off), except `intake --wave1 --latest/--head` (fz_latest.py), which fetches
the newest upstream version into a temp copy of the harness. Never prints input content: every line of subprocess
output is passed through fz_scrub before it is parsed; only paths, test and function names,
classes, signatures and PASS/SKIP/FAIL are printed. Run logs are only searched for one
fixed phrase, never printed.
"""
import datetime as dt, glob, os, re, subprocess

import fz_intake, fz_latest, fz_scrub
from fz_intake import go_env

WAVE1_DIRS = (os.path.join("harnesses", "upstream-wave1"), os.path.join("harnesses", "dashdiag-libs"))
DEFAULT_PRIVATE_ROOT = "~/proj/fuzz-upstream-wave1/private"
# Gate tests: every canary and narrowness test, plus tests named here that read saved inputs
# under another name.
_GATE_FUNC = re.compile(r"^Test\w*(?:Canary|Narrow)\w*$")
EXTRA_GATES = ("TestLoopCheckFlagsKnownLoops",)
_FUNC = re.compile(r"^func (?:\([^)]*\)\s*)?(\w+)\(", re.M)
# The default known-findings dir each harness falls back to: ...,"crashers", "upstream-wave1", "<lib-version>")
_LIBDIR = re.compile(r'"crashers",\s*"upstream-wave1",\s*"([\w.@+-]+)"')
_RESULT = re.compile(r"^--- (PASS|SKIP|FAIL): (Test\w+) \(")


def _bodies(src):
    """{func name: source text up to the next top-level func} for one Go file."""
    ms = list(_FUNC.finditer(src))
    return {m.group(1): src[m.start():(ms[i + 1].start() if i + 1 < len(ms) else len(src))]
            for i, m in enumerate(ms)}


def input_readers(bodies):
    """Names of the functions that read WAVE1_KNOWN_FINDINGS_DIR, directly or through a
    helper that does (a fixed point over the package's call graph, by name)."""
    readers = {n for n, b in bodies.items() if "WAVE1_KNOWN_FINDINGS_DIR" in b}
    while True:
        more = {n for n, b in bodies.items() if n not in readers
                and any(re.search(r"\b%s\(" % re.escape(r), b) for r in readers)}
        if not more:
            return readers
        readers |= more


def _tree(repo, top):
    """A repo-relative tree name ("harnesses/upstream-wave1"), resolved through FZ_HARNESSES."""
    if top.startswith("harnesses/") or top == "harnesses":
        return os.path.join(fz_intake.harnesses_dir(repo), top[len("harnesses/"):])
    return os.path.join(repo, top)


def gate_packages(repo):
    """[(pkg_dir, label, [libdirs], [(test name, reads_input)])] for every package under the
    wave-1 harness trees that declares a gate test."""
    out = []
    for top in WAVE1_DIRS:
        base = _tree(repo, top)
        if not os.path.isdir(base):
            continue
        for dp, dns, fns in os.walk(base):
            dns[:] = sorted(x for x in dns if x != "testdata" and not x.startswith("."))
            bodies, libs = {}, set()
            for f in sorted(fns):
                if not f.endswith("_test.go"):
                    continue
                with open(os.path.join(dp, f), errors="replace") as fh:
                    src = fh.read()
                bodies.update(_bodies(src))
                libs.update(_LIBDIR.findall(src))
            names = sorted(n for n in bodies if _GATE_FUNC.match(n) or n in EXTRA_GATES)
            if names:
                readers = input_readers(bodies)
                label = os.path.relpath(dp, fz_intake.harnesses_dir(repo)).replace(os.sep, "/")
                out.append((dp, label, sorted(libs), [(n, n in readers) for n in names]))
    return out


def test_libs(pkg_dir):
    """{function name: set of lib dirs} for a package's tests, following the helper call graph:
    a test that calls a loader whose default path names <lib-version> belongs to that lib."""
    bodies = {}
    for f in sorted(os.listdir(pkg_dir)):
        if f.endswith("_test.go"):
            with open(os.path.join(pkg_dir, f), errors="replace") as fh:
                bodies.update(_bodies(fh.read()))
    libs = {n: set(_LIBDIR.findall(b)) for n, b in bodies.items()}
    changed = True
    while changed:
        changed = False
        for n, b in bodies.items():
            for r in bodies:
                if r != n and libs[r] and not libs[r] <= libs[n] and re.search(r"\b%s\(" % re.escape(r), b):
                    libs[n] |= libs[r]
                    changed = True
    return libs


def test_groups(pkg_dir, libs, tests):
    """([(lib dir or None, [test names])], {unresolved names}). One lib: all tests share it, as
    before. Several: each input-reading test takes the one lib its helpers name; inline tests need
    none; an input-reading test that names zero or several is unresolved (reported FAIL)."""
    if len(libs) <= 1:
        return [(libs[0] if libs else None, [n for n, _ in tests])], set()
    tl = test_libs(pkg_dir)
    groups, unresolved = {}, set()
    for n, reads in tests:
        ls = tl.get(n, set())
        if not reads:
            groups.setdefault(None, []).append(n)
        elif len(ls) == 1:
            groups.setdefault(next(iter(ls)), []).append(n)
        else:
            unresolved.add(n)
    return sorted(groups.items(), key=lambda kv: kv[0] or ""), unresolved


def known_dir(private_root, libdir):
    """Where a harness's saved inputs live under a root laid out like the repo's crashers tree."""
    return os.path.join(private_root, "crashers", "upstream-wave1", libdir)


def run_gates(pkg_dir, names, env, timeout=900):
    """go test -v the named tests; return ({name: PASS|SKIP|FAIL}, scrubbed output)."""
    pat = "^(%s)$" % "|".join(re.escape(n) for n in names)
    try:
        p = subprocess.run(["go", "test", "-count=1", "-v", "-timeout", "%ds" % timeout, "-run", pat, "."],
                           cwd=pkg_dir, env=env, capture_output=True, text=True, errors="replace",
                           timeout=timeout + 60)
        text = fz_scrub.scrub(p.stdout + "\n" + p.stderr)
    except subprocess.TimeoutExpired:
        return {}, "panic: test timed out"
    res = {}
    for ln in text.splitlines():
        m = _RESULT.match(ln)
        if m and m.group(2) in names:
            res[m.group(2)] = m.group(1)
    return res, text


def canaries(fz, a):
    """Run the gate tests with each package's saved inputs taken from --inputs-root.
    Tests that never read a file are reported as inline; exit 1 on any SKIP, FAIL or
    missing input dir."""
    root = os.path.abspath(os.path.expanduser(a.inputs_root or fz.REPO))
    print("inputs root: %s" % root)
    pkgs = gate_packages(fz.REPO)
    if not pkgs:
        print("no canary or narrowness tests found under %s" % ", ".join(WAVE1_DIRS))
        return 2
    counts = {k: {"PASS": 0, "SKIP": 0, "FAIL": 0} for k in ("input", "inline")}
    missing = []
    for pkg_dir, label, libs, tests in pkgs:
        groups, unresolved = test_groups(pkg_dir, libs, tests)
        res, text = {}, ""
        for lib, names in groups:
            env = go_env()
            if lib:
                kd = known_dir(root, lib)
                env["WAVE1_KNOWN_FINDINGS_DIR"] = kd
                if not os.path.isdir(kd) and (label, kd) not in missing:
                    missing.append((label, kd))
            else:
                # No saved-input loader here; still never let a test fall back into the checkout.
                env["WAVE1_KNOWN_FINDINGS_DIR"] = root
            r, t = run_gates(pkg_dir, names, env)
            res.update(r)
            text += t + "\n"
        why = ""
        if groups and not res:
            cls = fz_scrub.classify(text)[0]
            why = " (no result: %s)" % ("build or setup failed" if cls == "harness-error" else cls)
        for n, reads in tests:
            kind = "input" if reads else "inline"
            if n in unresolved:
                counts[kind]["FAIL"] += 1
                print("%-26s %-48s %-6s %s" % (label, n, kind, "FAIL (cannot tell which known-findings dir "
                                               "it reads: none or several of %s)" % ", ".join(libs)))
                continue
            st = res.get(n, "FAIL")
            counts[kind][st] += 1
            print("%-26s %-48s %-6s %s%s" % (label, n, kind, st, why if n not in res else ""))
    for label, kd in missing:
        print("missing input: %s known-findings dir not present: %s" % (label, kd))
    ci, cl = counts["input"], counts["inline"]
    print("summary: %d input-reading canaries: PASS %d | SKIP %d | FAIL %d; "
          "%d inline tests: PASS %d | SKIP %d | FAIL %d; missing input dirs %d"
          % (sum(ci.values()), ci["PASS"], ci["SKIP"], ci["FAIL"],
             sum(cl.values()), cl["PASS"], cl["SKIP"], cl["FAIL"], len(missing)))
    bad = ci["SKIP"] + ci["FAIL"] + cl["SKIP"] + cl["FAIL"] + len(missing)
    if bad:
        print("NOT GREEN: a SKIP, FAIL or missing input leaves a waiver unguarded")
    return 1 if bad else 0


# ---- intake --wave1 -----------------------------------------------------------------

MINIMIZE_KILLED = re.compile(r"fuzzing process hung or terminated unexpectedly while minimizing")
TS_FORMAT = "%Y%m%dT%H%M%SZ"
VERDICTS = ("new", "known-record", "known-waived", "pre-minimization-artifact", "flaky", "no-repro")


def offline_env(**extra):
    env = go_env()
    env["GOPROXY"] = "off"     # report only: never fetch a module
    env["GOWORK"] = "off"
    env.pop("WAVE1_NO_WAIVERS", None)
    env.update(extra)
    return env


def check_pins(repo):
    """Run harnesses/upstream-wave1/check-pins.sh. Returns (ok, scrubbed output lines)."""
    script = os.path.join(fz_intake.harnesses_dir(repo), "upstream-wave1", "check-pins.sh")
    if not os.path.isfile(script):
        return False, ["check-pins.sh not found: %s" % script]
    try:
        p = subprocess.run([script], cwd=os.path.dirname(script), env=offline_env(), capture_output=True,
                           text=True, errors="replace", timeout=600)
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, ["check-pins.sh did not run: %s" % type(e).__name__]
    return p.returncode == 0, fz_scrub.scrub(p.stdout + "\n" + p.stderr).splitlines()


def harness_dir(repo, module):
    """The harness module dir for a private-tree <module> name (dashdiag-libs or a wave-1 dir)."""
    for cand in (os.path.join(fz_intake.harnesses_dir(repo), "upstream-wave1", module), os.path.join(fz_intake.harnesses_dir(repo), module)):
        if os.path.isfile(os.path.join(cand, "go.mod")):
            return cand
    return None


def minimize_killed(private_root, module, fn, ts):
    """True when the run log for this crasher says the worker died while minimizing.
    Only a fixed phrase is searched; no log text is returned."""
    for p in glob.glob(os.path.join(private_root, "runs", "*", "%s.%s.%s.log" % (module, fn, ts))):
        try:
            with open(p, errors="replace") as f:
                if MINIMIZE_KILLED.search(f.read()):
                    return True
        except OSError:
            pass
    return False


def entry_time(e):
    try:
        return dt.datetime.strptime(e["name"], TS_FORMAT).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return dt.datetime.fromtimestamp(os.path.getmtime(e["path"]), dt.timezone.utc)


def known_sigs(fz):
    """{signature: record id} from index/signatures.json plus every record's own signature."""
    out = dict(fz.read_index("signatures.json"))
    for r in fz.load():
        if r.get("signature"):
            out.setdefault(r["signature"], r["id"])
    return out


def classify_entry(repo, private_root, e, sigs, runs=fz_intake.RUNS):
    """Replay one private-tree crasher and return a result dict:
    verdict (one of VERDICTS, or unmapped), sig, cls, n (failing runs with waivers)."""
    out = {"entry": e, "sig": "", "cls": "", "n": 0, "record": "", "why": ""}
    mod_dir = harness_dir(repo, e["project"])
    h = fz_intake.find_harness(e["fn"], repo, mod_dir) if mod_dir else None
    if not e["input"] or not h:
        out.update(verdict="unmapped", why="no input file" if not e["input"] else "no harness for %s/%s"
                   % (e["project"], e["fn"]))
        return out
    res = fz_intake.replay(h, e["fn"], e, runs=runs, env=offline_env())
    failing = [t for f, t in res if f]
    out["n"] = len(failing)
    if failing and fz_scrub.classify(failing[0])[0] == "harness-error":
        out.update(verdict="unmapped", why="harness error")
        return out

    def sign(text):
        full, cls, sub, _ = fz_scrub.signature(text, e["fn"], h["module"], (h["test_file"],))
        out["sig"], out["cls"] = full[:12], cls + ("-" + sub if sub else "")
        out["record"] = sigs.get(out["sig"], "")

    if not res[0][0] and minimize_killed(private_root, e["project"], e["fn"], e["name"]):
        out["verdict"] = "pre-minimization-artifact"
        if failing:
            sign(failing[0])
        return out
    if failing:
        sign(failing[0])
        if len(failing) < runs:
            out["verdict"] = "flaky"
        else:
            out["verdict"] = "known-record" if out["record"] else "new"
        return out
    # Clean with waivers: does a waiver hide it?
    off = fz_intake.replay(h, e["fn"], e, runs=1, env=offline_env(WAVE1_NO_WAIVERS="1"))
    if off[0][0] and fz_scrub.classify(off[0][1])[0] != "harness-error":
        sign(off[0][1])
        out["verdict"] = "known-waived"
    else:
        out["verdict"] = "no-repro"
        out["why"] = "clean with and without waivers (fixed, parked oracle, or not reproducible)"
    return out


def _is_corpus_file(path):
    try:
        with open(path, "rb") as f:
            return f.read(15) == b"go test fuzz v1"
    except OSError:
        return False


def wave1_entries(private_root):
    """One entry per crasher input: a dir holding several Go corpus files is expanded so every
    input is replayed, not just the first (the entry path then names the file)."""
    entries, _ = fz_intake.discover(os.path.join(private_root, "crashers"))
    out = []
    for e in entries:
        ins = [p for p in e.get("inputs", []) if _is_corpus_file(p)]
        if len(ins) > 1:
            out.extend(dict(e, input=p, path=p) for p in ins)
        else:
            out.append(e)
    return out


def intake(fz, a):
    """Report only: classify every private-tree crasher per signature. No registry writes."""
    repo = fz.REPO
    root = os.path.abspath(os.path.expanduser(a.private_root or DEFAULT_PRIVATE_ROOT))
    print("mode: report only (wave-1); private root: %s" % root)
    ok, lines = check_pins(repo)
    for ln in lines:
        if ln.strip():
            print("pins: " + ln)
    if not ok:
        print("REFUSED: check-pins.sh failed; harnesses do not build the pinned versions. Fix the pins first.")
        return 2
    if not os.path.isdir(os.path.join(root, "crashers")):
        print("no crashers dir under %s" % root)
        return 2
    sigs = known_sigs(fz)
    results = [classify_entry(repo, root, e, sigs) for e in wave1_entries(root)]
    print_report(results)
    if getattr(a, "latest", False) or getattr(a, "head", False):
        fz_latest.annotate(repo, results, head=getattr(a, "head", False), harness_dir=harness_dir)
        fz_latest.print_latest(results)
    return 0


def group_results(results):
    """{(verdict, module, fn, sig): [results]} for the mapped results."""
    groups = {}
    for r in results:
        if r["verdict"] == "unmapped":
            continue
        e = r["entry"]
        groups.setdefault((r["verdict"], e["project"], e["fn"], r["sig"] or "-"), []).append(r)
    return groups


def print_report(results):
    groups = group_results(results)
    for (verdict, mod, fn, sig), rs in sorted(groups.items(), key=lambda kv: (VERDICTS.index(kv[0][0]), kv[0][1:])):
        r0 = rs[0]
        extra = (" " + r0["record"]) if r0["record"] else ""
        print("%-26s %-12s %-28s %-14s %-36s crashers %d%s" % (verdict, sig, r0["cls"] or "-", mod, fn,
                                                               len(rs), extra))
        for r in rs:
            print("    %s  replay %d/%d%s" % (r["entry"]["path"], r["n"], fz_intake.RUNS,
                                            ("  (" + r["why"] + ")") if r["why"] else ""))
    for r in results:
        if r["verdict"] == "unmapped":
            print("unmapped                   %s (%s)" % (r["entry"]["path"], r["why"]))
    counts = {v: 0 for v in VERDICTS + ("unmapped",)}
    for r in results:
        counts[r["verdict"]] += 1
    print("summary: " + " | ".join("%s %d" % kv for kv in counts.items()))


# ---- shapes -----------------------------------------------------------------------

PARK_THRESHOLD = 3


def parse_since(s):
    m = re.fullmatch(r"(\d+)([mhd])", (s or "24h").strip())
    if not m:
        raise ValueError("--since takes N followed by m, h or d (e.g. 24h)")
    unit = {"m": "minutes", "h": "hours", "d": "days"}[m.group(2)]
    return dt.timedelta(**{unit: int(m.group(1))})


def shape_rows(results):
    """[(module, fn, {new class: set(sig)}, {verdict: set(sig or path)})] per target."""
    by = {}
    for r in results:
        if r["verdict"] == "unmapped":
            continue
        e = r["entry"]
        new, other = by.setdefault((e["project"], e["fn"]), ({}, {}))
        if r["verdict"] == "new":
            new.setdefault(r["cls"], set()).add(r["sig"])
        else:
            other.setdefault(r["verdict"], set()).add(r["sig"] or e["path"])
    return [(m, f, new, other) for (m, f), (new, other) in sorted(by.items())]


def shapes(fz, a):
    """Advisory: distinct new signatures per (module, Func) in the window; PARK-CANDIDATE
    when one target has PARK_THRESHOLD or more new signatures of one class."""
    repo = fz.REPO
    root = os.path.abspath(os.path.expanduser(a.private_root or DEFAULT_PRIVATE_ROOT))
    try:
        window = parse_since(a.since)
    except ValueError as e:
        print(e)
        return 2
    since = dt.datetime.now(dt.timezone.utc) - window
    print("mode: advisory (wave-1); private root: %s; since %s" % (root, since.strftime(TS_FORMAT)))
    ok, lines = check_pins(repo)
    if not ok:
        for ln in lines:
            if ln.strip():
                print("pins: " + ln)
        print("REFUSED: check-pins.sh failed; harnesses do not build the pinned versions. Fix the pins first.")
        return 2
    sigs = known_sigs(fz)
    entries = [e for e in wave1_entries(root) if entry_time(e) >= since]
    results = [classify_entry(repo, root, e, sigs) for e in entries]
    unmapped = sum(1 for r in results if r["verdict"] == "unmapped")
    for mod, fn, new, other in shape_rows(results):
        n_new = sum(len(v) for v in new.values())
        rest = " | ".join("%s %d" % (k, len(other[k])) for k in VERDICTS if k in other)
        by_cls = ", ".join("%s %d" % (c, len(s)) for c, s in sorted(new.items()))
        print("%-14s %-36s new signatures %d%s%s" % (mod, fn, n_new, (" (" + by_cls + ")") if by_cls else "",
                                                   (" | " + rest) if rest else ""))
        for c, s in sorted(new.items()):
            if len(s) >= PARK_THRESHOLD:
                print("PARK-CANDIDATE %s %s: %d new signatures of class %s in the window (%s). "
                      "Advisory: consider parking that oracle instead of adding waivers."
                      % (mod, fn, len(s), c, ", ".join(sorted(s))))
    print("summary: %d crasher dirs in the window, %d unmapped" % (len(entries), unmapped))
    return 0


# ---- waiver-checklist -------------------------------------------------------------

def _rel(repo, p):
    hd = fz_intake.harnesses_dir(repo)
    hr = os.path.relpath(p, hd)
    if hd != os.path.join(repo, "harnesses") and not hr.startswith(".."):
        return "harnesses/" + hr.replace(os.sep, "/")
    return os.path.relpath(p, repo).replace(os.sep, "/")


def libdirs_for(repo, fn):
    """crashers/upstream-wave1/<lib-version> dirs that already hold a <fn> dir (up to 3 deep)."""
    base = os.path.join(repo, "crashers", "upstream-wave1")
    out = []
    if not os.path.isdir(base):
        return out
    for lib in sorted(os.listdir(base)):
        top = os.path.join(base, lib)
        for dp, dns, _ in os.walk(top):
            if fn in dns:
                out.append(lib)
                break
            if dp.count(os.sep) - top.count(os.sep) >= 2:
                dns[:] = []
    return out


def pick_gate_file(pkg, fn):
    """The _test.go file that already holds this target's gate tests: one with gate tests that
    mentions fn (or the target's name without Fuzz), else any with gate tests, else known_test.go."""
    with_gates, mentions = [], []
    short = fn[len("Fuzz"):].lower()
    for f in sorted(os.listdir(pkg)):
        if not f.endswith("_test.go"):
            continue
        with open(os.path.join(pkg, f), errors="replace") as fh:
            src = fh.read()
        if not any(_GATE_FUNC.match(n) for n in _bodies(src)):
            continue
        with_gates.append(f)
        if fn in src or (short and short in f.lower().replace("_", "")):
            mentions.append(f)
    return (mentions or with_gates or ["known_test.go"])[0]


def waiver_checklist(fz, a):
    """Print the five artifacts a waiver needs, with real file and test names from the
    harness and placeholders for every human decision. No Go code, no input bytes."""
    repo, mod, fn, sig = fz.REPO, a.module, a.func, a.signature
    if not re.fullmatch(r"[0-9a-f]{12}", sig):
        print("signature must be 12 lowercase hex characters (as printed by intake --wave1)")
        return 2
    mdir = harness_dir(repo, mod)
    h = fz_intake.find_harness(fn, repo, mdir) if mdir else None
    if not h:
        print("no wave-1 harness declares %s in module %s" % (fn, mod))
        return 2
    pkg = h["pkg_dir"]
    fuzz_file = _rel(repo, os.path.join(pkg, h["test_file"]))
    gates = next((t for d, _, libs, t in gate_packages(repo) if os.path.samefile(d, pkg)), [])
    libs = next((libs for d, _, libs, t in gate_packages(repo) if os.path.samefile(d, pkg)), [])
    found = libdirs_for(repo, fn)
    lib = found[0] if len(found) == 1 else "<lib-version>"
    lib_warn = []
    if len(found) > 1:
        lib_warn.append("       note: saved inputs for %s exist under several lib dirs: %s" % (fn, ", ".join(found)))
    elif not found:
        lib_warn.append("       note: no saved input for %s in crashers/upstream-wave1/ yet; name the dir"
                        " <owner>-<repo>-<pinned version> like the others" % fn)
    if libs and lib not in libs:
        lib_warn.append("       note: this package's loaders already read %s. fz.py canaries sets"
                        " WAVE1_KNOWN_FINDINGS_DIR per test, from the loader helper whose default path names the"
                        " lib dir, so give the new canary its own helper naming %s (a canary that reaches no"
                        " lib dir, or two, is reported FAIL)." % (", ".join(libs), lib))
    gate_file = _rel(repo, os.path.join(pkg, pick_gate_file(pkg, fn)))
    canaries = [n for n, _ in gates if n.endswith("Canary")]
    rec = known_sigs(fz).get(sig)
    known_dir_rel = "crashers/upstream-wave1/%s" % lib
    saved = "%s/%s/<UTC ts>/" % (known_dir_rel, fn)
    prog = "%s/progress/progress_test.go" % known_dir_rel
    pdir = os.path.join(repo, os.path.dirname(prog))
    have = sorted(f for f in os.listdir(pdir) if f.endswith("_test.go")) if os.path.isdir(pdir) else []
    if have and "progress_test.go" not in have:
        prog = "%s/progress/%s" % (known_dir_rel, have[0])
    prog_note = ("exists; files there: " + ", ".join(have)) if have else "new file"
    L = ["waiver checklist: %s %s signature %s%s" % (mod, fn, sig, (" (record %s)" % rec) if rec else ""),
         "Placeholders in <angle brackets> are decisions for a human: how narrow the waiver is, its",
         "shape name and its record. This tool writes nothing.",
         "",
         "[ ] 1. Narrow predicate in the harness",
         "       file: %s (the file that declares %s)" % (fuzz_file, fn),
         "       add func <shapeName>(...) bool matching ONLY this shape, and call it where %s" % fn,
         "       checks the failing oracle as: if !waiversOff() && <shapeName>(...) { <reach marker>; return }",
         "       (waiversOff = WAVE1_NO_WAIVERS=1, so intake --wave1 can still see it as known-waived)",
         "[ ] 2. Narrowness test",
         "       file: %s" % gate_file,
         "       test: Test<ShapeName>Narrow: the predicate is true for synthetic inputs of this shape and",
         "       false for the nearest neighbours that must still fail the oracle",
         "[ ] 3. Canary reading the saved input",
         "       input: copy the private crasher dir to %s" % saved,
         "       (from <private-root>/crashers/%s/%s/<UTC ts>/; never paste it anywhere else)" % (mod, fn)] + lib_warn + [
         "       file: %s" % gate_file,
         "       test: TestKnownFinding<Lib><N>Canary: loads the input via WAVE1_KNOWN_FINDINGS_DIR"
         " (default %s), fails if the predicate does not cover it, fails if it no longer reproduces" % known_dir_rel,
         "       existing canaries here: %s" % (", ".join(canaries) if canaries else "none"),
         "[ ] 4. Registry record and notes (run from registry/)"]
    if rec:
        L += ["       record exists: python3 fz.py show %s" % rec,
              "       python3 fz.py set %s notes='\"<existing notes>; waived in %s by <shapeName>, canary"
              " TestKnownFinding<Lib><N>Canary\"' guard='\"%s: <shapeName>\"'" % (rec, fuzz_file, fuzz_file)]
    else:
        L += ["       python3 fz.py new --module <library module path> --title '%s: <short shape description>'"
              " --class <class>" % fn,
              "       python3 fz.py set <KFZ-ID> signature='\"%s\"' repro.private_path='\"%s\"'"
              " crashers='[\"%s\"]' guard='\"%s: <shapeName>\"' security=<true|false>"
              " notes='\"<why; waived by <shapeName>; canary TestKnownFinding<Lib><N>Canary>\"'"
              % (sig, saved, saved, fuzz_file)]
    L += ["[ ] 5. Progression test (turns red when upstream fixes it)",
          "       file: %s (%s)" % (prog, prog_note),
          "       test: Test<Lib><N>Progress",
          "       python3 fz.py set <KFZ-ID> progression='{\"kind\": \"go-test\", \"module\": \"<library module path>\","
          " \"affected_version\": \"<pinned version>\", \"test_file\": \"%s\", \"test_name\": \"Test<Lib><N>Progress\"}'"
          % prog,
          "",
          "Then: python3 fz.py canaries (exit 0), python3 fz.py intake --wave1 (this signature known-waived),",
          "python3 fz.py check."]
    print("\n".join(L))
    return 0


def run(fz, a):
    if a.cmd == "canaries":
        return canaries(fz, a)
    if a.cmd == "intake":
        return intake(fz, a)
    if a.cmd == "shapes":
        return shapes(fz, a)
    if a.cmd == "waiver-checklist":
        return waiver_checklist(fz, a)
    raise SystemExit("unknown wave-1 command %s" % a.cmd)
