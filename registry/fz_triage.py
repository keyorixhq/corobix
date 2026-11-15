"""Triage helpers for `fz.py intake`: stop a re-found or already-fixed defect from becoming a new
active record (KFZ-2026-086 re-found KFZ-2026-037, the jsonschema/v6 huge-exponent panic, which
upstream had fixed two weeks before).

  possible_duplicates(recs, module, cls)  records already held for the same module
  latest_check(fz, r, h, entry, latest)   replay a new upstream record's crasher on the latest
                                          release and on the default branch; mark it not-reportable
                                          when upstream already fixed it

Report-only for anything inconclusive: a build error or network failure never changes a record.
"""


def possible_duplicates(recs, module, cls):
    """Existing records for the same module. Same class sorts first."""
    same = [x for x in recs if x.get("module") == module]
    return sorted(same, key=lambda x: (x.get("class") != cls, x["id"]))


def duplicate_line(fid, cls, same):
    parts = ["%s[%s]%s" % (x["id"], x.get("disposition"), " same-class" if x.get("class") == cls else "")
             for x in same[:4]]
    return "possible-duplicate %s: the registry already holds this module: %s" % (fid, ", ".join(parts))


def latest_check(fz, r, h, entry, latest=None):
    """Replay on the latest release, then (only if it still fails there) on the default branch.

    Verdicts:
      pin-only        clean on the latest release: fixed upstream in a release   -> not-reportable
      fixed-on-head   fails on the latest release, clean on the default branch   -> not-reportable,
                      unreleased fix (the KFZ-2026-037 shape)
      both            fails on both                                              -> report candidate
      latest-error / latest-only / no-repro                                      -> record unchanged
    Returns (verdict, line)."""
    import fz_latest  # lazy: fz_latest imports fz_intake, which imports this module
    latest = latest or fz_latest.latest_replay
    lr = latest(h, entry["fn"], entry, "latest")
    v = fz_latest.verdict(True, lr["state"])
    vers = ", ".join("%s %s" % kv for kv in sorted(lr["versions"].items())) or "latest"
    if v == "both":
        hd = latest(h, entry["fn"], entry, "default-branch")
        if hd["state"] == "clean":
            v = "fixed-on-head"
            vers = ", ".join("%s %s" % kv for kv in sorted(hd["versions"].items())) or "default branch"
    if v in ("pin-only", "fixed-on-head"):
        where = "released in" if v == "pin-only" else "fixed on the default branch (unreleased) at"
        r["disposition"] = "not-reportable"
        r["notes"] = (r.get("notes", "") + "; intake latest-replay: clean on %s, so %s %s. Search upstream issues for the "
                      "matching report and link it here" % (vers, where, vers)).lstrip("; ")
        r["next"] = {"date": (fz.today()).isoformat(),
                     "text": "bump pin" if v == "pin-only" else "bump pin when a release contains the fix"}
    return v, "latest      %s %s (%s)" % (r["id"], v, vers)
