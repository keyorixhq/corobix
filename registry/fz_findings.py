"""fz.py intake --finding DIR --scope S [--apply]: file records written by `crbx-fz quick --findings DIR`.

Input: one JSON file per root cause, schema "crbx-fz.finding/v1" (engine/finding in this repo). Each
record is re-validated here (the registry never trusts the producer): known schema, severity
"unrated", no stored crash input, evidence only for Go runtime errors, one line, at most 160 bytes,
relative location. Then:
  - same engine signature as a record the registry already holds -> "known", nothing written;
  - else a new record is allocated (next KFZ id), disposition "active", severity "unrated", the
    engine's own verdict kept under `crbxfz` (the registry's `triage` key is the AI-T1 format and is
    left empty for that step), repro path "TODO" until a person attaches the reproducer.
Scope cannot be known by the engine, so --scope is required. Dry run unless --apply.
Standard library only.
"""
import glob, json, os, re

import fz_triage

SCHEMA = "crbx-fz.finding/v1"
CLASSES = {"panic-index", "panic-nil", "panic-other", "stack-overflow", "out-of-memory",
           "unbounded-allocation", "timeout", "superlinear-cost", "oracle-mismatch", "unclassified"}
RUNTIME_CLASSES = {"panic-index", "panic-nil"}
MAX_EVIDENCE = 160
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
SIG = re.compile(r"[0-9a-f]{32}")
LIBVER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")


def validate(r):
    """Errors that make a record unacceptable; [] when it can be filed."""
    errs = []
    if not isinstance(r, dict):
        return ["not a JSON object"]
    if r.get("schema") != SCHEMA:
        errs.append("schema is %r, want %r" % (r.get("schema"), SCHEMA))
    for k in ("title", "module", "class", "signature"):
        if not isinstance(r.get(k), str) or not r[k].strip():
            errs.append("%s is empty" % k)
    src, loc, rep, dates = (r.get(k) for k in ("source", "location", "repro", "dates"))
    for name, obj, keys in (("source", src, ("tool", "target")), ("location", loc, ("file",)),
                            ("repro", rep, ("command",)), ("dates", dates, ("found",))):
        if not isinstance(obj, dict):
            errs.append("%s is missing" % name)
            continue
        for k in keys:
            if not isinstance(obj.get(k), str) or not obj[k].strip():
                errs.append("%s.%s is empty" % (name, k))
    if r.get("class") not in CLASSES:
        errs.append("class %r is not a crbx-fz class" % r.get("class"))
    if isinstance(r.get("signature"), str) and not SIG.fullmatch(r["signature"]):
        errs.append("signature is not 32 hex")
    lv = r.get("library_version")
    if lv is not None and (not isinstance(lv, str) or not LIBVER.fullmatch(lv)):
        errs.append("library_version is not a module version or tag")
    if r.get("severity") != "unrated":
        errs.append("severity must be 'unrated', got %r" % r.get("severity"))
    if isinstance(rep, dict) and rep.get("input_kept") is not False:
        errs.append("repro.input_kept must be false: crash input is never stored in a record")
    if isinstance(loc, dict):
        f = loc.get("file") or ""
        if f.startswith("/") or ".." in f.split("/"):
            errs.append("location.file %r must be relative to the module root" % f)
        if not isinstance(loc.get("line"), int) or loc["line"] < 1:
            errs.append("location.line must be an integer >= 1")
    if isinstance(dates, dict) and not DATE.fullmatch(str(dates.get("found") or "")):
        errs.append("dates.found is not YYYY-MM-DD")
    ev = r.get("evidence") or ""
    if not isinstance(ev, str) or len(ev) > MAX_EVIDENCE or "\n" in ev or "\r" in ev:
        errs.append("evidence must be one line of at most %d bytes" % MAX_EVIDENCE)
    elif ev and r.get("class") not in RUNTIME_CLASSES:
        errs.append("evidence is only allowed for Go runtime errors (panic-index, panic-nil)")
    return errs


def build(fz, recs, r, scope):
    """The registry record for a valid engine record (not saved)."""
    rec = fz.new_record(recs, r["module"], r["title"], r["class"], scope=scope, severity="unrated",
                        private_path="TODO: attach the reproducer (crbx-fz command in repro.command)")
    rec["dates"] = {"found": r["dates"]["found"]}
    rec["source"] = "fuzz"
    rec["signature"] = r["signature"][:12]
    rec["repro"]["command"] = r["repro"]["command"]
    t = r.get("triage") or {}
    rec["crbxfz"] = {"tool": r["source"]["tool"], "version": r["source"].get("version", ""),
                     "target": r["source"]["target"], "signature": r["signature"],
                     "location": "%s:%d" % (r["location"]["file"], r["location"]["line"]),
                     "commit": r.get("commit", ""),
                     "verdict": {"label": t.get("label", ""), "rule": t.get("rule", ""),
                                 "confidence": t.get("confidence", "")}}
    if r.get("library_version"):
        # the version of the fuzzed library (engine field library_version); `versions` is the
        # registry's free-text field and is filled only when it is empty, never overwritten
        rec["crbxfz"]["library_version"] = r["library_version"]
        if not rec.get("versions"):
            rec["versions"] = r["library_version"]
    if r.get("evidence"):
        rec["crbxfz"]["evidence"] = r["evidence"]
    rec["notes"] = "Filed from crbx-fz (%s): %s. Engine verdict: %s. Not yet reviewed by a person." % (
        r["source"]["target"], r["class"], t.get("label") or "none")
    return rec


def known(recs, r):
    for x in recs:
        if (x.get("crbxfz") or {}).get("signature") == r["signature"]:
            return x
    return None


def run(fz, a):
    if not a.scope:
        print("--finding needs --scope (upstream or first-party): the engine cannot know it")
        return 2
    paths = sorted(glob.glob(os.path.join(a.finding, "*.json")))
    if not paths:
        print("no *.json in %s" % a.finding)
        return 2
    recs = fz.load()
    rc, counts = 0, {"new": 0, "known": 0, "refused": 0}
    for p in paths:
        name = os.path.basename(p)
        try:
            with open(p) as f:
                r = json.load(f)
        except (OSError, ValueError) as e:
            print("REFUSED %s: unreadable (%s)" % (name, e))
            counts["refused"] += 1; rc = 2
            continue
        errs = validate(r)
        if errs:
            print("REFUSED %s: %s" % (name, "; ".join(errs)))
            counts["refused"] += 1; rc = 2
            continue
        old = known(recs, r)
        if old:
            print("known    %s -> %s [%s]" % (name, old["id"], old.get("disposition")))
            counts["known"] += 1
            continue
        same = fz_triage.possible_duplicates(recs, r["module"], r["class"])
        rec = build(fz, recs, r, a.scope)
        print("new      %s -> %s  %s  [%s]" % (name, rec["id"], rec["title"], r["triage"]["label"] if r.get("triage") else "-"))
        if same:
            print("         " + fz_triage.duplicate_line(rec["id"], r["class"], same))
        if a.apply:
            fz.save(rec)
        recs.append(rec)
        counts["new"] += 1
    print("%s: %d new, %d known, %d refused%s" % (a.finding, counts["new"], counts["known"], counts["refused"],
                                                  "" if a.apply else " (dry run; --apply writes)"))
    return rc
