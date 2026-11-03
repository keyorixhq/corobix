#!/usr/bin/env python3
"""fz.py: findings registry tool. Standard library only (python >= 3.8).

One JSON file per finding in ./findings/. Dates are the source of truth; the stage,
deadline and talk counters are derived from them. Never put crash bytes in a record:
only the PRIVATE PATH of the reproducer.

Commands: check | list [--all] | due [--days N] | counters | render | new | set | show
"""
import argparse, datetime as dt, glob, json, os, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
FDIR = os.path.join(ROOT, "findings")
VIEW = os.path.join(ROOT, "VIEW.md")
DISPOSITIONS = ["active", "not-reportable", "withdrawn", "duplicate"]
DATE_KEYS = ["found", "reproduced", "reported", "acknowledged", "fixed"]
WINDOW_DAYS = 90
ALLOWED_REPRO = ("fuzz-repro/", "crashers/", "registry/", "upstream", "pkcs7-fuzz", "harnesses/")
REQUIRED = ["id", "title", "module", "scope", "class", "severity", "disposition", "dates"]


def load():
    out = []
    for p in sorted(glob.glob(os.path.join(FDIR, "KFZ-*.json"))):
        with open(p) as f:
            r = json.load(f)
        r["_path"] = p
        out.append(r)
    return out


def save(r):
    p = r.pop("_path")
    with open(p, "w") as f:
        json.dump(r, f, indent=2, ensure_ascii=False)
        f.write("\n")
    r["_path"] = p


def d(s):
    return dt.date.fromisoformat(s) if s else None


def today():
    return dt.date.today()


def is_public(r):
    return bool(r.get("public_proof"))


def stage(r):
    dts, s = r.get("dates", {}), "unrecorded"
    for k in ["found", "reproduced", "reported", "acknowledged"]:
        if dts.get(k):
            s = k
    if dts.get("fixed"):
        s = "fixed"
    return s


def deadline(r):
    if r.get("disposition") != "active" or is_public(r) or r["dates"].get("fixed"):
        return None
    if r.get("deadline_override"):
        return d(r["deadline_override"])
    rep = r["dates"].get("reported")
    return d(rep) + dt.timedelta(days=WINDOW_DAYS) if rep else None


def check(recs):
    errs, warns, ids = [], [], set()
    for r in recs:
        fid = r.get("id", "?")
        for k in REQUIRED:
            if k not in r:
                errs.append(f"{fid}: missing '{k}'")
        if os.path.basename(r["_path"]) != f"{fid}.json":
            errs.append(f"{fid}: filename does not match id")
        if fid in ids:
            errs.append(f"{fid}: duplicate id")
        ids.add(fid)
        if r.get("disposition") not in DISPOSITIONS:
            errs.append(f"{fid}: bad disposition")
        prev = None
        for k in DATE_KEYS:
            v = r.get("dates", {}).get(k)
            if v:
                try:
                    dv = d(v)
                except ValueError:
                    errs.append(f"{fid}: bad date {k}={v}")
                    continue
                if k in ("found", "reproduced", "reported") and prev and dv < prev:
                    errs.append(f"{fid}: {k} {v} earlier than previous stage")
                if k in ("found", "reproduced", "reported"):
                    prev = dv
        if r.get("disposition") == "active":
            if not r["dates"].get("found"):
                warns.append(f"{fid}: no found date")
            if r["dates"].get("reported") and not r.get("channel"):
                errs.append(f"{fid}: reported but no channel")
            if not r.get("repro", {}).get("private_path"):
                warns.append(f"{fid}: no repro path recorded")
            elif "TODO" in r["repro"]["private_path"]:
                warns.append(f"{fid}: repro path is a TODO")
            else:
                pp = r["repro"]["private_path"]
                if not any(a in pp for a in ALLOWED_REPRO):
                    errs.append(f"{fid}: repro path outside allowed locations: {pp}")
                elif " " not in pp and pp.startswith(("~/", "registry/")):
                    base = os.environ.get("FZ_PROJ")
                    if pp.startswith("registry/"):
                        path = os.path.join(os.path.dirname(ROOT), pp)
                    elif pp.startswith("~/proj/") and base:
                        path = os.path.join(base, pp[len("~/proj/"):])
                    else:
                        path = os.path.expanduser(pp)
                    if not os.path.exists(path):
                        warns.append(f"{fid}: repro path not found on this machine: {pp}")
        for u in r.get("public_proof", []):
            if not u.startswith("http"):
                errs.append(f"{fid}: public_proof entry is not a URL")
    return errs, warns


def counters(recs):
    act = [r for r in recs if r["disposition"] == "active" and r.get("security", True)]
    c = {
        "found": len(act),
        "reproduced": sum(1 for r in act if r["dates"].get("reproduced")),
        "reported": sum(1 for r in act if r["dates"].get("reported")),
        "acknowledged": sum(1 for r in act if r["dates"].get("acknowledged")),
        "fixed": sum(1 for r in act if r["dates"].get("fixed")),
        "public": sum(1 for r in act if is_public(r)),
    }
    c["libraries_reported"] = len({r["module"] for r in act if r["dates"].get("reported")})
    c["other"] = len(recs) - len(act)  # not counted: non-security or non-active
    return c


def row(r):
    dl = deadline(r)
    return [r["id"], r["module"], r["class"], r["severity"], stage(r),
            r["dates"].get("reported") or "-", dl.isoformat() if dl else "-",
            "yes" if is_public(r) else "no", "yes" if r["dates"].get("fixed") else "no"]


HEAD = ["ID", "Module", "Class", "Sev", "Stage", "Reported", "Deadline", "Public", "Fixed"]


def table(rows, md=False):
    rows = [HEAD] + rows
    if md:
        out = ["| " + " | ".join(rows[0]) + " |", "|" + "---|" * len(HEAD)]
        out += ["| " + " | ".join(x) + " |" for x in rows[1:]]
        return "\n".join(out)
    w = [max(len(x[i]) for x in rows) for i in range(len(HEAD))]
    return "\n".join("  ".join(c.ljust(w[i]) for i, c in enumerate(x)) for x in rows)


def due_items(recs, days):
    items, lim = [], today() + dt.timedelta(days=days)
    for r in recs:
        if r["disposition"] != "active":
            continue
        dl = deadline(r)
        if dl and dl <= lim:
            items.append((dl, r["id"], f"DEADLINE ({'OVERDUE ' if dl < today() else ''}{(dl - today()).days}d): {r['title']}"))
        n = r.get("next")
        if n and n.get("date") and d(n["date"]) <= lim:
            dd = d(n["date"])
            items.append((dd, r["id"], f"ACTION ({'OVERDUE ' if dd < today() else ''}{(dd - today()).days}d): {n.get('text','')}"))
    return sorted(items)


def render(recs):
    c, L = counters(recs), []
    L.append("# Findings registry view\n")
    L.append("GENERATED by fz.py render. Do not edit; edit findings/*.json instead.\n")
    L.append(f"Generated {today().isoformat()}.\n")
    L.append("## Talk counters (active findings)\n")
    L.append(f"found {c['found']} | reproduced {c['reproduced']} | reported {c['reported']} "
             f"(in {c['libraries_reported']} libraries) | acknowledged {c['acknowledged']} | "
             f"fixed {c['fixed']} | public {c['public']}\n")
    if c["other"]:
        L.append(f"Not counted: {c['other']} record(s) with another disposition.\n")
    L.append("## All findings\n")
    L.append(table([row(r) for r in recs], md=True) + "\n")
    L.append("## Due in the next 45 days (and overdue)\n")
    for dd, fid, txt in due_items(recs, 45):
        L.append(f"- {dd.isoformat()} {fid}: {txt}")
    L.append("\n## Details\n")
    for r in recs:
        L.append(f"### {r['id']} {r['title']}\n")
        L.append(f"- module: {r['module']} {r.get('versions','')}  | scope: {r['scope']} | disposition: {r['disposition']}")
        for a in r.get("advisory", []):
            L.append(f"- advisory: {a.get('id','')} ({a.get('visibility','')}) {a.get('url','')}")
        if r.get("cve") or r.get("go_id"):
            L.append(f"- cve: {r.get('cve')} | go id: {r.get('go_id')}")
        if r.get("public_proof"):
            L.append("- public proof: " + ", ".join(r["public_proof"]))
        rc = r.get("reachability", {})
        if rc:
            L.append(f"- reachability: keyorix={rc.get('keyorix','?')} dashdiag={rc.get('dashdiag','?')}. {rc.get('note','')}")
        if r.get("guard"):
            L.append(f"- guard: {r['guard']}")
        if r.get("credit"):
            L.append(f"- credit: {r['credit'].get('status','')}. {r['credit'].get('note','')}")
        if r.get("repro"):
            L.append(f"- repro (private): {r['repro'].get('private_path','')}")
        if r.get("notes"):
            L.append(f"- notes: {r['notes']}")
        L.append("")
    with open(VIEW, "w") as f:
        f.write("\n".join(L) + "\n")
    print("wrote", VIEW)


def setpath(r, path, val):
    cur = r
    parts = path.split(".")
    for p in parts[:-1]:
        cur = cur.setdefault(p, {})
    try:
        val = json.loads(val)
    except ValueError:
        pass
    if val == "" or val is None:
        cur.pop(parts[-1], None)
    else:
        cur[parts[-1]] = val


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("check")
    l = sp.add_parser("list"); l.add_argument("--all", action="store_true")
    du = sp.add_parser("due"); du.add_argument("--days", type=int, default=30)
    sp.add_parser("counters")
    sp.add_parser("render")
    sh = sp.add_parser("show"); sh.add_argument("id")
    n = sp.add_parser("new")
    n.add_argument("--module", required=True); n.add_argument("--title", required=True)
    n.add_argument("--class", dest="cls", required=True)
    n.add_argument("--scope", default="upstream"); n.add_argument("--severity", default="unrated")
    s = sp.add_parser("set", help="set a field: set ID path=value (value parsed as JSON, empty clears)")
    s.add_argument("id"); s.add_argument("assign", nargs="+")
    a = ap.parse_args()
    recs = load()
    if a.cmd == "check":
        e, w = check(recs)
        for x in w: print("warn:", x)
        for x in e: print("ERROR:", x)
        print(f"{len(recs)} records, {len(e)} errors, {len(w)} warnings")
        sys.exit(1 if e else 0)
    elif a.cmd == "list":
        print(table([row(r) for r in recs if a.all or r["disposition"] == "active"]))
    elif a.cmd == "due":
        for dd, fid, txt in due_items(recs, a.days):
            print(dd.isoformat(), fid, txt)
    elif a.cmd == "counters":
        for k, v in counters(recs).items(): print(f"{k}: {v}")
    elif a.cmd == "render":
        render(recs)
    elif a.cmd == "show":
        r = next(x for x in recs if x["id"] == a.id)
        print(json.dumps({k: v for k, v in r.items() if k != "_path"}, indent=2))
    elif a.cmd == "new":
        yr = today().year
        nums = [int(x["id"].split("-")[-1]) for x in recs if x["id"].startswith(f"KFZ-{yr}-")]
        fid = f"KFZ-{yr}-{(max(nums) + 1 if nums else 1):03d}"
        r = {"id": fid, "title": a.title, "module": a.module, "scope": a.scope, "class": a.cls,
             "severity": a.severity, "disposition": "active", "dates": {"found": today().isoformat()},
             "repro": {"private_path": "TODO"}, "notes": ""}
        r["_path"] = os.path.join(FDIR, f"{fid}.json")
        save(r); print("created", r["_path"])
    elif a.cmd == "set":
        r = next(x for x in recs if x["id"] == a.id)
        for kv in a.assign:
            k, _, v = kv.partition("=")
            setpath(r, k, v)
        save(r); print("updated", a.id)


if __name__ == "__main__":
    main()
