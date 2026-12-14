"""fz.py intake: crasher dirs -> deduplicated, reproduced registry records.

Standard library only. Never reads or prints crasher input content: the input file is
only copied (by the OS) into a temporary copy of the harness module and replayed with
`go test`; everything printed is a path, hash, class or function name.
"""
import datetime as dt, fnmatch, os, re, shutil, subprocess, sys, tempfile, urllib.request

import fz_scrub, fz_triage, fz_verdict

IGNORE_PROJECTS = {"upstream-wave1"}   # owned by another session: never touched
HEX16 = re.compile(r"^[0-9a-f]{16}$")
RUNS = 3
FIRST_PARTY_HINTS = ("keyorixhq/",)


def notify(line, target=None, cls="registry"):
    """POST a one-line neutral summary to $NTFY_TOPIC (same pattern as rediscovery-check.sh).
    With target and $FZ_ALERT_STATE set, an identical alert for the same (cls, target) within 24 h is dropped (fz_alerts)."""
    topic = os.environ.get("NTFY_TOPIC")
    if not topic:
        return
    state = os.environ.get("FZ_ALERT_STATE")
    if target and state:
        import fz_alerts
        try:
            if not fz_alerts.should_send(state, cls, target, "-", line, log=os.environ.get("FZ_ALERT_LOG")):
                return
        except OSError:
            pass  # fail open
    try:
        req = urllib.request.Request(topic, data=line.encode(), headers={"Title": "fuzz intake"})
        urllib.request.urlopen(req, timeout=10).close()
    except Exception:
        pass


def parse_meta(entry_dir):
    """meta.txt key=value lines up to the first '---' (metadata only, never the failure text)."""
    out, p = {}, os.path.join(entry_dir, "meta.txt")
    if not os.path.isfile(p):
        return out
    with open(p, errors="replace") as f:
        for ln in f:
            if ln.startswith("---"):
                break
            k, sep, v = ln.rstrip("\n").partition("=")
            if sep:
                out[k] = v[:200]
    return out


def discover(root, project=None):
    """Yield crasher entries under root: the children of every Fuzz* directory.
    Layouts: <project>/<pkg>/<Fn>/<hash>/..., <project>/<pkg>/<Fn>/<ts>/<hash>, <project>/<Fn>/<name>."""
    out, ignored = [], []
    root = os.path.abspath(root)
    for dp, dns, fns in os.walk(root):
        dns.sort()
        if dp == root:
            for dn in list(dns):
                if dn in IGNORE_PROJECTS:
                    ignored.append(dn)
                    dns.remove(dn)
            continue
        base = os.path.basename(dp)
        if not re.match(r"^Fuzz\w*$", base):
            continue
        rel = os.path.relpath(dp, root).split(os.sep)
        proj = rel[0]
        if project and proj != project:
            dns[:] = []
            continue
        pkg = "/".join(rel[1:-1])
        for name in sorted(dns + fns):
            if name.startswith(".") or name == "logs":
                continue
            ep = os.path.join(dp, name)
            out.append({"project": proj, "pkg": pkg, "fn": base, "name": name, "path": ep,
                        "input": pick_input(ep), "inputs": pick_inputs(ep)})
        dns[:] = []   # entries are leaves
    return out, ignored


def pick_inputs(ep):
    """Every candidate input in a crasher entry: the file itself, or the files of the dir
    (16-hex names first, then the rest, each sorted; meta.txt, NOTE.md and *.log excluded)."""
    if os.path.isfile(ep):
        return [ep]
    cands = sorted(n for n in os.listdir(ep)
                   if os.path.isfile(os.path.join(ep, n)) and n not in ("meta.txt", "NOTE.md")
                   and not n.endswith(".log"))
    hexed = [n for n in cands if HEX16.match(n)]
    return [os.path.join(ep, n) for n in hexed + [n for n in cands if n not in hexed]]


def pick_input(ep):
    """The first candidate (what `intake` replays); `intake --wave1` replays all of pick_inputs."""
    ins = pick_inputs(ep)
    return ins[0] if ins else None


def go_module_name(mod_dir):
    try:
        with open(os.path.join(mod_dir, "go.mod")) as f:
            m = re.search(r"^module\s+(\S+)", f.read(), re.M)
        return m.group(1) if m else ""
    except OSError:
        return ""


def first_party_dirs():
    """project -> checkout holding that project's own Fuzz targets. FZ_FIRST_PARTY_DIRS=
    "keyorix=/path,dashdiag=/path" overrides; the defaults are ~/proj/keyorix and ~/proj/dashdiag."""
    out = {}
    for p in ("keyorix", "dashdiag"):
        d = os.path.expanduser("~/proj/" + p)
        if os.path.isdir(d):
            out[p] = d
    for part in os.environ.get("FZ_FIRST_PARTY_DIRS", "").split(","):
        k, sep, v = part.partition("=")
        if sep and k.strip():
            out[k.strip()] = os.path.expanduser(v.strip())
    return out


def harnesses_dir(repo):
    """Where the harness trees live. They are tool code, kept in corobix-private, while `repo` is the
    data repo (crashers, corpus): FZ_HARNESSES points at them, default <repo>/harnesses."""
    return os.environ.get("FZ_HARNESSES") or os.path.join(repo, "harnesses")


def find_harness(fn, repo, module_dir=None):
    """Find the module dir + package dir declaring `func <fn>(`. Returns dict or None."""
    pat = re.compile(r"^func %s\(" % re.escape(fn), re.M)
    hd = harnesses_dir(repo)
    roots = [os.path.abspath(module_dir)] if module_dir else [
        os.path.join(hd, n) for n in sorted(os.listdir(hd))
        if os.path.isdir(os.path.join(hd, n))] if os.path.isdir(hd) else []
    for mod in roots:
        for dp, dns, fns in os.walk(mod):
            dns[:] = sorted(d for d in dns if d != "testdata" and not d.startswith("."))
            for f in sorted(fns):
                if f.endswith("_test.go"):
                    try:
                        with open(os.path.join(dp, f), errors="replace") as fh:
                            if pat.search(fh.read()):
                                return {"module_dir": mod, "pkg_dir": dp, "test_file": f,
                                        "module": go_module_name(mod)}
                    except OSError:
                        pass
    return None


def go_env():
    env = dict(os.environ)
    env.setdefault("GOTOOLCHAIN", "local")
    return env


_REL_REPLACE = re.compile(r"(=>\s*)(\.\.?/\S*)")


def absolutize_replaces(src_mod, dst_mod):
    """A relative `replace x => ../y` in the copied go.mod points nowhere from the temp
    dir; make it absolute against the original module dir."""
    p = os.path.join(dst_mod, "go.mod")
    try:
        with open(p) as f:
            s = f.read()
    except OSError:
        return
    t = _REL_REPLACE.sub(lambda m: m.group(1) + os.path.normpath(os.path.join(src_mod, m.group(2))), s)
    if t != s:
        with open(p, "w") as f:
            f.write(t)


def replay(h, fn, entry, runs=RUNS, timeout=120, env=None, prepare=None):
    """Replay one input `runs` times in a temp copy of the harness module.
    Returns list of (failed: bool, scrubbed_output). `env` defaults to go_env().
    `prepare(copied_module_dir)` runs on the copy before the tests (fz_latest uses it to move the
    target to another version); it returns None, or an error word, which is reported as a
    harness error."""
    tmp = tempfile.mkdtemp(prefix="fz-intake-")
    try:
        dst = os.path.join(tmp, "mod")
        shutil.copytree(h["module_dir"], dst, symlinks=True,
                        ignore=shutil.ignore_patterns(".git", ".scratch"))
        absolutize_replaces(h["module_dir"], dst)
        if prepare:
            err = prepare(dst)
            if err:
                return [(True, "harness-error: %s" % err)] * max(1, runs)
        rel_pkg = os.path.relpath(h["pkg_dir"], h["module_dir"])
        pkg = os.path.normpath(os.path.join(dst, rel_pkg))
        cdir = os.path.join(pkg, "testdata", "fuzz", fn)
        os.makedirs(cdir, exist_ok=True)
        sub = os.path.basename(entry["input"])
        shutil.copyfile(entry["input"], os.path.join(cdir, sub))
        res = []
        for _ in range(runs):
            try:
                p = subprocess.run(["go", "test", "-count=1", "-timeout", "%ds" % timeout,
                                    "-run", "^%s$/^%s$" % (re.escape(fn), re.escape(sub)), "."],
                                   cwd=pkg, env=env or go_env(), capture_output=True, text=True,
                                   errors="replace", timeout=timeout + 60)
                res.append((p.returncode != 0, fz_scrub.scrub(p.stdout + "\n" + p.stderr)))
            except subprocess.TimeoutExpired:
                res.append((True, "panic: test timed out"))
        return res
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def module_guess(fr, fallback):
    if not fr:
        return fallback, False
    fnname = fr[0]
    i = fnname.rfind("/")
    pkg = fnname[i + 1:].split(".")[0]
    ip = fnname[:i + 1] + pkg
    parts = ip.split("/")
    if parts[0].count(".") and len(parts) >= 3:
        n = 4 if len(parts) > 3 and re.fullmatch(r"v\d+", parts[3]) else 3
        mod = "/".join(parts[:n])
    else:
        mod = ip
    return mod, any(h in ip for h in FIRST_PARTY_HINTS)


def relpath(repo, p):
    """Repo-relative spelling of a path. A path under the harness trees keeps the spelling
    "harnesses/<rest>" wherever they live, so records do not depend on the checkout layout."""
    hd = harnesses_dir(repo)
    if hd != os.path.join(repo, "harnesses"):
        hr = os.path.relpath(p, hd)
        if not hr.startswith(".."):
            return "harnesses/" + hr.replace(os.sep, "/")
    r = os.path.relpath(p, repo)
    return p if r.startswith("..") else r.replace(os.sep, "/")


def run(fz, a):
    apply_ = a.apply
    repo = fz.REPO
    root = a.crashers_root or os.path.join(repo, "crashers")
    recs = fz.load()
    byid = {r["id"]: r for r in recs}
    cidx = fz.read_index("crashers.json")
    sidx = fz.read_index("signatures.json")
    entries, ignored = discover(root, a.project)
    dirty = set()
    if a.mark_false_positive:
        return mark_fp(fz, a, recs, byid, cidx, entries, root, repo, apply_)
    if a.mark_handled:
        return mark_handled(fz, a, recs, byid, cidx, entries, repo, apply_)
    if a.attach and a.attach not in byid:
        print("--attach: no such record %s" % a.attach)
        return 2
    stats = {"new": 0, "duplicate": 0, "attached": 0, "unmapped": 0, "flaky": 0, "known": 0,
             "handled": 0, "ignored": len(ignored)}
    unmapped = []
    lines = []
    fpd = first_party_dirs()
    for e in entries:
        rel = relpath(repo, e["path"])
        if rel in cidx:
            owner = byid.get(cidx[rel])
            stats["handled" if owner and owner.get("disposition") == "handled-elsewhere" else "known"] += 1
            continue
        if not e["input"]:
            stats["unmapped"] += 1; unmapped.append((rel, "no input file")); continue
        if len(e.get("inputs", [])) > 1:
            lines.append("note       %s holds %d inputs; only the first is replayed (intake --wave1 replays"
                         " the Go corpus files)" % (rel, len(e["inputs"])))
        h = find_harness(e["fn"], repo, a.module_dir)
        if not h and not a.module_dir and e["project"] in fpd:
            # first-party targets live in the project's own checkout, not in harnesses/
            h = find_harness(e["fn"], repo, fpd[e["project"]])
        if not h:
            stats["unmapped"] += 1; unmapped.append((rel, "no harness for " + e["fn"])); continue
        res = replay(h, e["fn"], e)
        failing = [t for f, t in res if f]
        if failing and fz_scrub.classify(failing[0])[0] == "harness-error":
            stats["unmapped"] += 1; unmapped.append((rel, "harness error")); continue
        n = len(failing)
        full, cls, sub, fr = fz_scrub.signature(failing[0] if failing else "", e["fn"], h["module"],
                                                (h["test_file"],))
        sig12 = full[:12]
        known = sig12 in sidx
        target = sidx.get(sig12) or a.attach
        if target:
            r = byid[target]
            if rel not in r.setdefault("crashers", []):
                r["crashers"].append(rel)
            sidx[sig12] = r["id"]
            r.setdefault("signature", sig12)
            cidx[rel] = r["id"]; dirty.add(r["id"])
            kind = "duplicate" if known else "attached"
            stats[kind] += 1
            lines.append("%-10s %s <- %s" % (kind, r["id"], rel))
            continue
        flaky = n < RUNS
        mod, first_party = module_guess(fr, h["module"])
        rcls = cls + ("-" + sub if sub else "")
        if flaky:
            rcls += "-flaky"
        meta = parse_meta(e["path"])
        same = fz_triage.possible_duplicates(recs, mod, rcls)
        r = fz.new_record(recs, mod, "%s: %s (intake %s)" % (e["fn"], rcls, sig12), rcls,
                          "first-party" if first_party else "upstream", "unrated", rel)
        if n == RUNS:
            r["dates"]["reproduced"] = fz.today().isoformat()
        r["signature"] = sig12
        r["crashers"] = [rel]
        r["next"] = {"date": (fz.today() + dt.timedelta(days=2)).isoformat(), "text": "triage"}
        note = "intake %s: reproduced %d/%d; harness %s" % (fz.today().isoformat(), n, RUNS,
                                                          relpath(repo, h["module_dir"]))
        if flaky:
            note += "; flaky or not reproducible, reproduced date not set"
        if meta.get("input_sha256"):
            note += "; input_sha256=" + meta["input_sha256"][:16]
        r["notes"] = note
        recs.append(r); byid[r["id"]] = r; sidx[sig12] = r["id"]; cidx[rel] = r["id"]; dirty.add(r["id"])
        stats["new"] += 1
        if flaky:
            stats["flaky"] += 1
        if same:
            lines.append("dup-check   " + fz_triage.duplicate_line(r["id"], rcls, same))
            r["notes"] += "; possible duplicate of " + ", ".join(x["id"] for x in same[:3]) + " (same module)"
        if not first_party and not flaky and not a.no_latest:
            try:
                v, ln = fz_triage.latest_check(fz, r, h, e, getattr(a, "latest_fn", None))
                lines.append(ln)
                stats["fixed-upstream"] = stats.get("fixed-upstream", 0) + (v in ("pin-only", "fixed-on-head"))
            except Exception as ex:  # network, go get, build: inconclusive, the record stays as filed
                lines.append("latest      %s inconclusive (%s)" % (r["id"], type(ex).__name__))
        if getattr(a, "triage", False):
            try:
                import fz_ai_triage
                tn, tline = fz_ai_triage.triage(r, res, fuzz_func=e["fn"])
                r["triage_note"] = tn
                lines.append(tline)
            except Exception as ex:
                lines.append("triage     %s error (%s)" % (r["id"], type(ex).__name__))
        line = "%s %s %s %s reproduced %d/%d sig %s %s" % (r["id"], rcls, mod, e["fn"], n, RUNS, sig12, rel)
        lines.append("new        " + line)
        if apply_ and not a.no_notify:
            notify(line, target=r["id"], cls="intake")
    print("mode: %s" % ("apply" if apply_ else "dry-run"))
    for ln in lines:
        print(ln[:300])
    for rel, why in unmapped:
        print("unmapped   %s (%s)" % (rel, why))
    print("summary: " + " | ".join("%s %d" % (k, v) for k, v in stats.items()))
    if apply_:
        for r in recs:
            if r["id"] in dirty:
                fz.save(r)
        fz.write_index("crashers.json", cidx)
        fz.write_index("signatures.json", sidx)
    return 0


def mark_fp(fz, a, recs, byid, cidx, entries, root, repo, apply_):
    if not a.reason:
        print("--mark-false-positive requires --reason", file=sys.stderr)
        return 2
    want = a.mark_false_positive
    abs_want = os.path.abspath(want if os.path.isabs(want) else os.path.join(repo, want))
    sel = [e for e in entries if os.path.abspath(e["path"]) == abs_want
           or os.path.abspath(e["path"]).startswith(abs_want + os.sep)]
    if not sel:
        print("no crasher entries under %s" % want, file=sys.stderr)
        return 2
    rels = [relpath(repo, e["path"]) for e in sel]
    ids = sorted({cidx[x] for x in rels if x in cidx})
    if ids:
        r = byid[ids[0]]
    else:
        e = sel[0]
        scope = "first-party" if e["project"] in ("keyorix", "dashdiag") else "upstream"
        r = fz.new_record(recs, e["project"], "%s: false positive" % e["fn"], "false-positive",
                          scope, "unrated", rels[0])
        r["crashers"] = []
    r["disposition"] = "false-positive"
    r["notes"] = ((r.get("notes") or "") + ("; " if r.get("notes") else "") + "false-positive: " + a.reason)
    r.setdefault("dates", {})["closed"] = fz.today().isoformat()
    err = fz_verdict.gate(a, r, a.reason, fz.today())
    if err:
        print("--mark-false-positive %s" % err, file=sys.stderr)
        return 2
    for x in rels:
        if x not in r.setdefault("crashers", []):
            r["crashers"].append(x)
        cidx[x] = r["id"]
    print("mode: %s" % ("apply" if apply_ else "dry-run"))
    print("false-positive %s <- %d crasher dir(s)" % (r["id"], len(rels)))
    if r.get("verdict"):
        print("verdict: %s" % _verdict_line(fz, r["verdict"]))
    if apply_:
        fz.save(r)
        fz.write_index("crashers.json", cidx)
    return 0


def _verdict_line(fz, v):
    return "%s method=%s commit=%s recheck_by=%s" % (
        v["state"], "+".join(v["method"]), v["commit"], fz_verdict.recheck_date(v).isoformat())


def _matches(rel, want):
    """want is a repo-relative dir or fnmatch glob; an entry matches if it or an ancestor does."""
    want = want.rstrip("/")
    parts = rel.split("/")
    return any(fnmatch.fnmatchcase("/".join(parts[:i]), want) for i in range(1, len(parts) + 1))


def mark_handled(fz, a, recs, byid, cidx, entries, repo, apply_):
    """Record dirs as known without replaying them. One handled-elsewhere record per
    (project, Fuzz function) group; with --attach ID they are linked to that existing record."""
    if not a.reason:
        print("--mark-handled requires --reason", file=sys.stderr)
        return 2
    if a.attach:
        if a.attach not in byid:
            print("--attach: no such record %s" % a.attach, file=sys.stderr)
            return 2
    elif not a.ref:
        print("--mark-handled requires --ref (or --attach ID)", file=sys.stderr)
        return 2
    want = a.mark_handled
    if os.path.isabs(want):
        want = relpath(repo, want)
    sel = [(relpath(repo, e["path"]), e) for e in entries]
    sel = [(rel, e) for rel, e in sel if _matches(rel, want)]
    if not sel:
        print("no crasher entries match %s" % a.mark_handled, file=sys.stderr)
        return 2
    groups = {}
    for rel, e in sel:
        if rel in cidx:
            continue   # already known: repeated runs are no-ops
        groups.setdefault((e["project"], e["fn"]), []).append(rel)
    if a.attach and fz_verdict.CLAIM.search(a.reason) and groups:
        # a not-reproducible claim attached to a record that is not closed would carry no verdict
        # anywhere: the verdict block is only valid on a false-positive or handled-elsewhere record
        if byid[a.attach].get("disposition") not in fz_verdict.VERDICT_DISPOSITIONS:
            print("--mark-handled refused: the reason says not reproducible, but %s is %s; a verdict can only "
                  "be recorded on a false-positive or handled-elsewhere record" %
                  (a.attach, byid[a.attach].get("disposition")), file=sys.stderr)
            return 2
    print("mode: %s" % ("apply" if apply_ else "dry-run"))
    dirty = set()
    for (proj, fn), rels in sorted(groups.items()):
        if a.attach:
            r = byid[a.attach]
            r["notes"] = ((r.get("notes") or "") + ("; " if r.get("notes") else "") +
                          "linked by --mark-handled (%s): %s" % (fn, a.reason))
            verb = "linked"
            if r.get("disposition") in fz_verdict.VERDICT_DISPOSITIONS:
                r.setdefault("dates", {})["closed"] = fz.today().isoformat()
        else:
            scope = "first-party" if proj in ("keyorix", "dashdiag") else "upstream"
            r = fz.new_record(recs, proj, "%s: handled elsewhere" % fn, "handled-elsewhere",
                              scope, "unrated", rels[0])
            r["disposition"] = "handled-elsewhere"
            r["ref"] = a.ref
            r["notes"] = "handled-elsewhere: %s" % a.reason
            r["dates"]["closed"] = fz.today().isoformat()
            r["crashers"] = []
            recs.append(r); byid[r["id"]] = r
            verb = "handled-elsewhere"
        if r.get("disposition") in fz_verdict.VERDICT_DISPOSITIONS:
            err = fz_verdict.gate(a, r, a.reason, fz.today())
            if err:
                print("--mark-handled %s" % err, file=sys.stderr)
                return 2
            if r.get("verdict"):
                print("verdict: %s" % _verdict_line(fz, r["verdict"]))
        for x in rels:
            if x not in r.setdefault("crashers", []):
                r["crashers"].append(x)
            cidx[x] = r["id"]
        dirty.add(r["id"])
        print("%s %s <- %d crasher dir(s) of %s" % (verb, r["id"], len(rels), fn))
    if not groups:
        print("nothing to do: all matching dirs are already known")
    if apply_:
        for r in recs:
            if r["id"] in dirty:
                fz.save(r)
        fz.write_index("crashers.json", cidx)
    return 0
