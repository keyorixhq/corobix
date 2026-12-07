"""fz.py sync-prs: refresh fix_prs[].state from GitHub. Read-only on GitHub (`pr view` only).

Dry-run by default: one line per fix PR, stored state -> live state. `--apply` writes ONLY
fix_prs[].state. A MERGED PR on a record without dates.fixed prints a suggested `fz.py set`
command; dates.fixed is never set by this tool (a merged PR is not proof the defect is gone).

The CLI is `--gh`, else $FZ_GH, else `kgh` when on PATH, else `gh`. In the sandbox kgh cannot run
from a subprocess: run `kgh pr view N -R owner/repo --json number,state,mergedAt,url` by hand,
save the objects as a JSON list and pass `--from-json FILE`.
"""
import json, os, shutil, subprocess

FIELDS = "number,state,mergedAt,url"


def gh_cmd(a):
    return a.gh or os.environ.get("FZ_GH") or ("kgh" if shutil.which("kgh") else "gh")


def repo_of(url):
    # https://github.com/<owner>/<name>/pull/<n>
    parts = (url or "").split("/")
    return "/".join(parts[3:5]) if len(parts) >= 7 and parts[5] == "pull" else None


def load_saved(path):
    with open(path) as f:
        data = json.load(f)
    if isinstance(data, dict):
        data = [data]
    out = {}
    for v in data:
        rp = v.get("repo") or repo_of(v.get("url"))
        if rp and isinstance(v.get("number"), int):
            out[(rp, v["number"])] = v
    return out


def fetch(cmd, repo, num):
    """Returns (view dict, None) or (None, error text)."""
    try:
        p = subprocess.run([cmd, "pr", "view", str(num), "-R", repo, "--json", FIELDS],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, f"{cmd}: {e.__class__.__name__}"
    if p.returncode != 0:
        return None, f"{cmd} exit {p.returncode}: {(p.stderr or p.stdout).strip()[:160]}"
    try:
        return json.loads(p.stdout), None
    except ValueError:
        return None, f"{cmd}: output is not JSON"


def run(fz, a):
    recs = [r for r in fz.load() if r.get("fix_prs") and (not a.id or r["id"] == a.id)]
    if a.id and not recs:
        print(f"{a.id}: no such record or no fix_prs")
        return 1
    errs = [e for r in recs for e in fz.fix_pr_errors(r["id"], r["fix_prs"])]
    if errs:
        for e in errs:
            print("ERROR:", e)
        return 1
    saved = load_saved(a.from_json) if a.from_json else None
    cmd = None if saved is not None else gh_cmd(a)
    failed, changed, suggest, seen = 0, 0, [], {}
    for r in recs:
        dirty = False
        for p in r["fix_prs"]:
            key = (p["repo"], p["number"])
            if saved is not None:
                v, err = saved.get(key), None if key in saved else "not in --from-json file"
            else:
                if key not in seen:   # one query per PR, however many records share it
                    seen[key] = fetch(cmd, *key)
                v, err = seen[key]
            tag = f"{r['id']} {p['repo']}#{p['number']}"
            if err:
                failed += 1
                print(f"{tag}: ERROR {err}")
                continue
            live = v.get("state")
            if live not in fz.PR_STATES:
                failed += 1
                print(f"{tag}: ERROR unexpected state {live!r}")
                continue
            merged = (v.get("mergedAt") or "")[:10]
            print(f"{tag}: {p['state']} -> {live}" + (f" (merged {merged})" if merged else "")
                  + ("" if live == p["state"] else "  CHANGED"))
            if live != p["state"]:
                p["state"], dirty = live, True
            if live == "MERGED" and not r["dates"].get("fixed") and r.get("disposition") == "active":
                suggest.append(f"python3 fz.py set {r['id']} dates.fixed='\"{merged or 'YYYY-MM-DD'}\"'"
                               f"   # {p['repo']}#{p['number']} merged; verify the defect is gone first")
        if dirty:
            changed += 1
            if a.apply:
                fz.save(r)
    for s in suggest:
        print("suggest:", s)
    verb = "updated" if a.apply else "would update"
    print(f"{len(recs)} record(s) with fix PRs, {verb} {changed}, {failed} error(s)"
          + ("" if a.apply else " (dry-run; --apply writes fix_prs[].state)"))
    return 1 if failed else 0
