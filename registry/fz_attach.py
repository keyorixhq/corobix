"""fz.py attach-siblings: every crasher input gets a row, and no record is changed by a guess.

An input belongs to its fuzz function for certain, to a defect (record) only after a replay gives the same signature. So an
input that is in no record and not in index/crashers.json gets a row in index/inputs.json: its function, sha256, size and
status `candidate` (the record that covers a sibling input of the same function, or several) or `unattributed` (no record for
the function). Records are NOT touched, so a new defect of a function can never hide under an old, fixed record. An input a
record already names (its crashers, or a private_path that is a whole fuzz-function dir) is only added to crashers.json.
Replay (the progression pass) is what moves a row to `confirmed` or to a new record. Only paths and hashes are stored, never
input bytes (README rule 2). wave-1 (upstream-wave1) has its own waiver system and is skipped.
"""
import hashlib
import datetime
import os

import fz_intake


def _covered(rel, refs):
    return any(rel == k or rel.startswith(k.rstrip("/") + "/") for k in refs)


def plan(entries, repo, recs, cidx, known=()):
    """-> (attach [(rel, id, fn)], ambiguous [(rel, ids)], unmatched [rel], index_only [(rel, id)]). Pure: no writes.
    index_only: the input is already named by a record (its crashers or private_path, which may be a whole fuzz-function
    dir) but missing from index/crashers.json, so intake would still count it as unmapped."""
    refs = dict(cidx)
    for r in recs:
        for c in r.get("crashers") or []:
            refs.setdefault(c, r["id"])
        pp = (r.get("repro") or {}).get("private_path") or ""
        if pp.startswith("crashers/"):
            refs.setdefault(pp.split(" (")[0], r["id"])
    # an umbrella ref (a whole project or package dir, e.g. one record naming crashers/keyorix) names no input:
    # only refs down to the fuzz function (crashers/<project>/<pkg>/<Fuzz>) or deeper count as coverage
    refs = {k: v for k, v in refs.items() if len(k.rstrip("/").split("/")) >= 4}
    groups = {}
    for e in entries:
        rel = fz_intake.relpath(repo, e["path"])
        groups.setdefault((e["project"], e["pkg"], e["fn"]), []).append((rel, e))
    attach, ambiguous, unmatched, index_only = [], [], [], []
    for (proj, pkg, fn), items in sorted(groups.items()):
        ids = set()
        for rel, _ in items:
            for k, v in refs.items():
                if rel == k or rel.startswith(k.rstrip("/") + "/"):
                    ids.add(v)
        for rel, e in items:
            if e["name"].startswith("seed_") or rel in cidx or rel in known:
                continue
            if _covered(rel, refs):
                own = {v for k, v in refs.items() if rel == k or rel.startswith(k.rstrip("/") + "/")}
                if len(own) == 1:
                    index_only.append((rel, next(iter(own))))
                continue
            if len(ids) == 1:
                attach.append((rel, next(iter(ids)), fn))
            elif ids:
                ambiguous.append((rel, sorted(ids)))
            else:
                unmatched.append(rel)
    return attach, ambiguous, unmatched, index_only


def rows(repo, attach, ambiguous, unmatched, today):
    """-> {rel: row} for index/inputs.json. Pure apart from reading the input file for its hash and size."""
    out = {}

    def base(rel):
        p = os.path.join(repo, rel)
        b = open(p, "rb").read() if os.path.isfile(p) else b""
        parts = rel.split("/")
        return {"fn": parts[-2], "sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b), "added": today}
    for rel, rid, fn in attach:
        out[rel] = dict(base(rel), status="candidate", candidates=[rid])
    for rel, ids in ambiguous:
        out[rel] = dict(base(rel), status="candidate", candidates=list(ids))
    for rel in unmatched:
        out[rel] = dict(base(rel), status="unattributed", candidates=[])
    return out


def run(fz, a):
    repo = fz.REPO
    root = a.crashers_root or os.path.join(repo, "crashers")
    recs = fz.load()
    cidx = fz.read_index("crashers.json")
    iidx = fz.read_index("inputs.json")
    entries, _ = fz_intake.discover(root, None)
    attach, ambiguous, unmatched, index_only = plan(entries, repo, recs, cidx, known=iidx)
    print("mode: %s" % ("apply" if a.apply else "dry-run"))
    for rel, rid in index_only:
        cidx[rel] = rid
        print("index  %s <- %s (already named by the record)" % (rid, rel))
    new = rows(repo, attach, ambiguous, unmatched, datetime.date.today().isoformat())
    for rel, row in sorted(new.items()):
        print("%-12s %s %s" % (row["status"], ",".join(row["candidates"]) or "-", rel))
    iidx.update(new)
    print("%d candidate, %d unattributed, %d indexed (record already names them)" % (
        len(attach) + len(ambiguous), len(unmatched), len(index_only)))
    if a.apply and (new or index_only):
        fz.write_index("crashers.json", cidx)
        fz.write_index("inputs.json", iidx)
    return 0
