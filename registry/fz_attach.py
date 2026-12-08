"""fz.py attach-siblings: every crasher input belongs to a record.

A crasher input that is in no record and not in index/crashers.json is attached to the record that already
covers a sibling input of the SAME fuzz function (same project, package and Fuzz name). Nothing is replayed: the
note says so, and the progression pass (re-running inputs of fixed records on newer versions) is what tests it.
Inputs of a fuzz function that has no record yet, or whose siblings belong to more than one record, are only listed.
Only paths are stored, never input bytes (README rule 2). wave-1 (upstream-wave1) has its own waiver system and is skipped.
"""
import os

import fz_intake


def _covered(rel, refs):
    return any(rel == k or rel.startswith(k.rstrip("/") + "/") for k in refs)


def plan(entries, repo, recs, cidx):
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
            if e["name"].startswith("seed_") or rel in cidx:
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


def run(fz, a):
    repo = fz.REPO
    root = a.crashers_root or os.path.join(repo, "crashers")
    recs = fz.load()
    byid = {r["id"]: r for r in recs}
    cidx = fz.read_index("crashers.json")
    entries, _ = fz_intake.discover(root, None)
    attach, ambiguous, unmatched, index_only = plan(entries, repo, recs, cidx)
    print("mode: %s" % ("apply" if a.apply else "dry-run"))
    dirty = set()
    for rel, rid, fn in attach:
        r = byid[rid]
        if rel not in r.setdefault("crashers", []):
            r["crashers"].append(rel)
        r["notes"] = ((r.get("notes") or "") + ("; " if r.get("notes") else "") +
                      "auto-attached %s (same fuzz function, not replayed by the attach step)" % rel.split("/")[-1])
        cidx[rel] = rid
        dirty.add(rid)
        print("attach %s <- %s" % (rid, rel))
    for rel, rid in index_only:
        cidx[rel] = rid
        print("index  %s <- %s (already named by the record)" % (rid, rel))
    for rel, ids in ambiguous:
        print("ambiguous %s (siblings in %s)" % (rel, ", ".join(ids)))
    for rel in unmatched:
        print("no record %s" % rel)
    print("%d attached, %d indexed, %d ambiguous, %d without a record" % (len(attach), len(index_only), len(ambiguous), len(unmatched)))
    if a.apply and (attach or index_only):
        for r in recs:
            if r["id"] in dirty:
                fz.save(r)
        fz.write_index("crashers.json", cidx)
    return 0
