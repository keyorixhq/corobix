#!/usr/bin/env python3
"""fz.py: findings registry tool. Standard library only (python >= 3.8).

One JSON file per finding in ./findings/. Dates are the source of truth; the stage,
deadline and talk counters are derived from them. Never put crash bytes in a record:
only the PRIVATE PATH of the reproducer.

Commands: check | lifecycle-check | list [--all] | due [--days N] | counters | render | new | set | show
          | intake | progress   (see fz_intake.py, fz_progress.py)
          | sync-prs   (fix_prs[].state from GitHub, see fz_prs.py)
          | replay-inputs   (candidate inputs on current main, see fz_replay.py)
          | attach-siblings   (unindexed crasher inputs -> the record of their fuzz function, see fz_attach.py)
          | watch | latency   (upstream may already cover a record; upstream response times, see fz_watch.py)
          | found-by-proposal   (which target found which defect, read only TSV, see fz_foundby.py)
          | canaries | intake --wave1 | shapes | waiver-checklist   (wave-1, see fz_wave1.py)
          | intake --dast FILE | dast-health   (nuclei SARIF / ZAP JSON into the registry; heartbeat gaps, see fz_dast.py)
intake --wave1 --latest [--head] also replays each crasher on the newest release (and default
branch) of the harness's target modules (network, temp copy, waivers off) and prints a second
verdict: both | pin-only (fixed upstream: not-reportable, bump pin) | latest-only | no-repro |
latest-error. Report only. See fz_latest.py.
"""
import argparse, datetime as dt, glob, json, os, re, subprocess, sys
import fz_verdict, fz_foundby

ROOT = os.environ.get("FZ_ROOT") or os.path.dirname(os.path.abspath(__file__))
REPO = os.environ.get("FZ_REPO") or os.path.dirname(ROOT)
FDIR = os.path.join(ROOT, "findings")
VIEW = os.path.join(ROOT, "VIEW.md")
IDIR = os.path.join(ROOT, "index")
STALE_PROGRESSION_DAYS = 14
UNREPORTED_DEFECT_DAYS = 3  # a defect we hold must not wait: the 90-day clock only starts on report
DISPOSITIONS = ["active", "not-reportable", "withdrawn", "duplicate", "false-positive",
                "handled-elsewhere"]
DATE_KEYS = ["found", "reproduced", "reported", "acknowledged", "fixed"]
# Closed vocabularies. `defect_counters` splits on scope == "first-party" and treats every other
# value as upstream, so a variant spelling ("product", "keyorix", "third-party") silently moved
# defects into the wrong block (found 2026-12-04: 41 records). Severity is compared case-sensitively
# by readers, so "Moderate" and "moderate" were two values.
SCOPES = ["upstream", "first-party"]
SEVERITIES = ["unrated", "none", "informational", "low", "low-medium", "medium", "moderate", "high", "critical"]
WINDOW_DAYS = 90
ALLOWED_REPRO = ("fuzz-repro/", "crashers/", "registry/", "upstream", "pkcs7-fuzz", "harnesses/")
# first-party evidence kept outside this repo: ~/proj/<name>-private/... (never a public tree)
PRIVATE_REPRO = re.compile(r"~/proj/[A-Za-z0-9._-]+-private/")
REQUIRED = ["id", "title", "module", "scope", "class", "severity", "disposition", "dates"]
# optional, additive: how the defect was found, and the PRs that fix it
SOURCES = ("fuzz", "differential", "dast", "review", "external")
PR_STATES = ("OPEN", "MERGED", "CLOSED")
# optional, additive: typed links to anything outside the record; always a full https URL, never a bare "#N"
LINK_TYPES = ("pr", "issue", "advisory", "commit", "report", "other")
# records first found on or after this date are warned about bare "#N" / "owner/repo#N" refs in free text
LINKS_RULE_FROM = "2026-12-07"
_BARE_REF = re.compile(r"(?<![\w/.-])(?:[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]*#\d{2,6}\b")
_REPO_NAME = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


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
    os.makedirs(os.path.dirname(p), exist_ok=True)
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


def is_defect(r):
    """active + security:false = a DEFECT (reproducible bug, no security impact)."""
    return r.get("disposition") == "active" and r.get("security") is False


def is_vuln(r):
    return r.get("disposition") == "active" and r.get("security") is not False


def deadline(r):
    if r.get("security") is False:
        return None   # defects have no embargo/disclosure clock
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
                # a finding from code review or an inventory has no crasher to point at
                if r.get("source") != "review":
                    warns.append(f"{fid}: no repro path recorded")
            elif "TODO" in r["repro"]["private_path"]:
                warns.append(f"{fid}: repro path is a TODO")
            else:
                pp = r["repro"]["private_path"]
                if not (any(a in pp for a in ALLOWED_REPRO) or PRIVATE_REPRO.match(pp)):
                    errs.append(f"{fid}: repro path outside allowed locations: {pp}")
                elif " " not in pp and pp.startswith(("~/", "registry/", "crashers/")):
                    base = os.environ.get("FZ_PROJ")
                    if pp.startswith(("registry/", "crashers/")):
                        path = os.path.join(REPO, pp)
                    elif pp.startswith("~/proj/") and base:
                        path = os.path.join(base, pp[len("~/proj/"):])
                    else:
                        path = os.path.expanduser(pp)
                    if not os.path.exists(path):
                        warns.append(f"{fid}: repro path not found on this machine: {pp}")
        for u in r.get("public_proof", []):
            if not u.startswith("http"):
                errs.append(f"{fid}: public_proof entry is not a URL")
        import fz_repro
        for p in fz_repro.check_record(r):
            errs.append(f"{fid}: {p}")
        if r.get("scope") not in SCOPES:
            errs.append(f"{fid}: scope must be one of {SCOPES}, got {r.get('scope')!r}")
        if r.get("severity") not in SEVERITIES:
            errs.append(f"{fid}: severity must be one of {SEVERITIES}, got {r.get('severity')!r}")
        if r.get("disposition") == "active" and "security" not in r:
            warns.append(f"{fid}: active record has no security flag (unclassified; counted as a vulnerability until set)")
        if "security" in r and not isinstance(r["security"], bool):
            errs.append(f"{fid}: security must be true or false")
        if r.get("security") is False and not ((r.get("security_note") or "").strip()
                                               or (r.get("notes") or "").strip()):
            errs.append(f"{fid}: security:false requires a note (security_note or notes) saying why there is no security impact")
        if r.get("disposition") == "false-positive" and not (r.get("notes") or "").strip():
            errs.append(f"{fid}: false-positive requires a note")
        if r.get("disposition") == "handled-elsewhere":
            if not str(r.get("ref") or "").strip():
                errs.append(f"{fid}: handled-elsewhere requires a ref (ledger row text or PR number)")
            if not (r.get("notes") or "").strip():
                errs.append(f"{fid}: handled-elsewhere requires a note")
        ve, vw = fz_verdict.check_record(fid, r, today())
        errs += ve
        warns += vw
        sig = r.get("signature")
        if sig is not None and not re.fullmatch(r"[0-9a-f]{12}", str(sig)):
            errs.append(f"{fid}: signature must be 12 lowercase hex characters")
        cr = r.get("crashers", [])
        if not isinstance(cr, list) or not all(isinstance(x, str) and x for x in cr):
            errs.append(f"{fid}: crashers must be a list of paths")
        else:
            for x in cr:
                if os.path.isabs(x) or ".." in x.split("/"):
                    errs.append(f"{fid}: crasher path must be repo-relative: {x}")
        if "progression" in r:
            errs += progression_errors(fid, r["progression"])
        if "source" in r and r["source"] not in SOURCES:
            errs.append(f"{fid}: source must be one of {SOURCES}")
        if "links" in r:
            errs += link_errors(fid, r["links"])
        if (r.get("dates", {}).get("found") or "") >= LINKS_RULE_FROM:
            for fld in ("notes", "security_note"):
                if _BARE_REF.search(str(r.get(fld) or "")):
                    warns.append(f"{fid}: {fld} has a bare #N reference; use a full URL (and add it to links)")
            if _BARE_REF.search(str((r.get("next") or {}).get("text") or "")):
                warns.append(f"{fid}: next.text has a bare #N reference; use a full URL (and add it to links)")
        if "fix_prs" in r:
            e = fix_pr_errors(fid, r["fix_prs"])
            errs += e
            if not e and r.get("disposition") == "active" and not r.get("dates", {}).get("fixed") \
                    and any(p["state"] == "MERGED" for p in r["fix_prs"]):
                warns.append(f"{fid}: a fix PR is MERGED but dates.fixed is not set (decide by hand)")
        if "exemptions" in r:
            errs += exemption_errors(fid, r["exemptions"])
        for opt_str in ("cwe", "fix_direction", "duplicate_check"):
            v = r.get(opt_str)
            if v is not None and not isinstance(v, str):
                errs.append(f"{fid}: {opt_str} must be a string if present")
        if "found_by" in r:
            errs += fz_foundby.found_by_errors(fid, r["found_by"])
    w = fz_foundby.missing_warning(recs)
    if w:
        warns.append(w)
    return errs, warns


def link_errors(fid, links):
    """links: [{type, url, note?}]; url is a full https URL."""
    if not isinstance(links, list):
        return [f"{fid}: links must be a list"]
    errs = []
    for i, l in enumerate(links):
        at = f"{fid}: links[{i}]"
        if not isinstance(l, dict):
            errs.append(f"{at} must be an object")
            continue
        extra = set(l) - {"type", "url", "note"}
        if extra:
            errs.append(f"{at} has unknown keys: {', '.join(sorted(extra))}")
        if l.get("type") not in LINK_TYPES:
            errs.append(f"{at}.type must be one of {LINK_TYPES}")
        if not (isinstance(l.get("url"), str) and l["url"].startswith("https://")):
            errs.append(f"{at}.url must be a full https URL")
    return errs


def exemption_errors(fid, exs):
    """exemptions: [{repo, path, symbol?, note?}]: places in OUR code (a harness skip, a waiver) that exist
    only because of this defect and must go when it is fixed upstream. `fz.py progress` prints them when the
    defect stops reproducing. The code should carry the record id (a comment) so a ratchet test can find it."""
    if not isinstance(exs, list):
        return [f"{fid}: exemptions must be a list"]
    errs = []
    for i, e in enumerate(exs):
        at = f"{fid}: exemptions[{i}]"
        if not isinstance(e, dict):
            errs.append(f"{at} must be an object")
            continue
        extra = set(e) - {"repo", "path", "symbol", "note"}
        if extra:
            errs.append(f"{at} has unknown keys: {', '.join(sorted(extra))}")
        if not isinstance(e.get("repo"), str) or not _REPO_NAME.fullmatch(e["repo"]):
            errs.append(f"{at}.repo must be owner/name")
        p = e.get("path")
        if not isinstance(p, str) or not p or p.startswith("/") or ".." in p.split("/"):
            errs.append(f"{at}.path must be a repo-relative path")
        for k in ("symbol", "note"):
            if k in e and not (isinstance(e[k], str) and e[k]):
                errs.append(f"{at}.{k} must be a non-empty string if present")
    return errs


def fix_pr_errors(fid, prs):
    """fix_prs: [{repo, number, state, url, note?}]; state is the GitHub PR state (a draft is OPEN)."""
    if not isinstance(prs, list):
        return [f"{fid}: fix_prs must be a list"]
    errs, seen = [], set()
    for i, p in enumerate(prs):
        at = f"{fid}: fix_prs[{i}]"
        if not isinstance(p, dict):
            errs.append(f"{at} must be an object")
            continue
        extra = set(p) - {"repo", "number", "state", "url", "note"}
        if extra:
            errs.append(f"{at} has unknown keys: {', '.join(sorted(extra))}")
        repo, num, st, url = p.get("repo"), p.get("number"), p.get("state"), p.get("url")
        if not isinstance(repo, str) or not _REPO_NAME.fullmatch(repo):
            errs.append(f"{at}.repo must be owner/name")
        if not isinstance(num, int) or isinstance(num, bool) or num <= 0:
            errs.append(f"{at}.number must be a positive integer")
        if st not in PR_STATES:
            errs.append(f"{at}.state must be one of {PR_STATES}")
        if not (isinstance(repo, str) and isinstance(num, int)):
            continue
        if url != f"https://github.com/{repo}/pull/{num}":
            errs.append(f"{at}.url must be https://github.com/{repo}/pull/{num}")
        if (repo, num) in seen:
            errs.append(f"{at}: duplicate PR {repo}#{num}")
        seen.add((repo, num))
    return errs


PROG_KINDS = ("go-test", "script")


# class-level markers only: no quotes, hex byte tokens or escapes (those could carry input bytes)
_BYTE_LIKE = re.compile(r"\\x[0-9a-fA-F]|\\[0-7]{3}|\\u[0-9a-fA-F]{4}|\b0x[0-9a-fA-F]|[\"'`]")


def match_errors(fid, p, ex):
    errs, m = [], p.get("match")
    if ex != "match":
        return [f"{fid}: progression.match requires expect \"match\""]
    if not isinstance(m, list) or not m or not all(isinstance(x, str) and x for x in m):
        return [f"{fid}: progression.match must be a non-empty list of patterns"]
    for x in m:
        if len(x) > 200:
            errs.append(f"{fid}: progression.match pattern too long")
        elif _BYTE_LIKE.search(x):
            errs.append(f"{fid}: progression.match pattern must be class-level (no quotes, hex or byte escapes)")
        else:
            try:
                re.compile(x)
            except re.error:
                errs.append(f"{fid}: progression.match pattern is not a valid regex")
    return errs


def progression_errors(fid, p):
    errs = []
    if not isinstance(p, dict):
        return [f"{fid}: progression must be an object"]
    k = p.get("kind")
    if k not in PROG_KINDS:
        errs.append(f"{fid}: progression.kind must be one of {PROG_KINDS}")
    ex = p.get("expect", "fail")
    if ex not in ("fail", "match"):
        errs.append(f"{fid}: progression.expect must be \"fail\" or \"match\"")
    if ex == "match" or "match" in p:
        errs += match_errors(fid, p, ex)
    if p.get("track", "release") not in ("release", "default-branch"):
        errs.append(f"{fid}: progression.track must be \"release\" or \"default-branch\"")
    for key in ("expect", "match", "track", "branch"):
        if key in p and k != "go-test":
            errs.append(f"{fid}: progression.{key} only applies to kind go-test")
    for need in (["module", "affected_version", "test_file", "test_name"] if k == "go-test"
                 else ["script"] if k == "script" else []):
        if not p.get(need):
            errs.append(f"{fid}: progression.{need} is required for kind {k}")
    last = p.get("last")
    if last is not None:
        if not isinstance(last, dict):
            errs.append(f"{fid}: progression.last must be an object")
        else:
            try:
                d(last.get("checked_at"))
            except (ValueError, TypeError):
                errs.append(f"{fid}: progression.last.checked_at is not a date")
    return errs


def counters(recs):
    """Vulnerability counters (meaning unchanged). Defects are counted separately."""
    act = [r for r in recs if is_vuln(r)]
    c = {
        "found": len(act),
        "reproduced": sum(1 for r in act if r["dates"].get("reproduced")),
        "reported": sum(1 for r in act if r["dates"].get("reported")),
        "acknowledged": sum(1 for r in act if r["dates"].get("acknowledged")),
        "fixed": sum(1 for r in act if r["dates"].get("fixed")),
        "public": sum(1 for r in act if is_public(r)),
    }
    c["libraries_reported"] = len({r["module"] for r in act if r["dates"].get("reported")})
    c["other"] = len(recs) - len(act) - sum(1 for r in recs if is_defect(r))  # in neither block
    return c


def defect_status(r):
    """counted | unverified | not-present | not-reproduced for an active defect record."""
    if not r["dates"].get("reproduced"):
        return "not-reproduced"
    if r.get("scope") == "first-party":
        return "counted"
    last = (r.get("progression") or {}).get("last")
    if r["dates"].get("fixed"):
        return "counted"   # was present when found, since fixed upstream
    if not last:
        return "unverified"
    res = last.get("latest_result")
    if res == "still present":
        return "counted"
    if res == "not reproduced":
        return "not-present"
    return "unverified"   # inconclusive control, error, not run


def defect_counters(recs):
    """Defects: found / reported / fixed per scope, plus the ids left out and why."""
    out = {"upstream": {"found": 0, "reported": 0, "fixed": 0},
           "first-party": {"found": 0, "reported": 0, "fixed": 0},
           "unverified": [], "not-present": []}
    for r in recs:
        if not is_defect(r):
            continue
        st = defect_status(r)
        if st == "counted":
            c = out["first-party" if r.get("scope") == "first-party" else "upstream"]
            c["found"] += 1
            c["reported"] += 1 if r["dates"].get("reported") else 0
            c["fixed"] += 1 if r["dates"].get("fixed") else 0
        elif st in ("unverified", "not-present"):
            out[st].append(r["id"])
    return out


def counter_lines(recs):
    c, dc = counters(recs), defect_counters(recs)
    L = ["Vulnerabilities (security findings, active)",
         f"found {c['found']} | reproduced {c['reproduced']} | reported {c['reported']} "
         f"(in {c['libraries_reported']} libraries) | acknowledged {c['acknowledged']} | "
         f"fixed {c['fixed']} | public {c['public']}",
         "",
         "Defects (reproducible bugs, no security impact)"]
    for sc in ("upstream", "first-party"):
        x = dc[sc]
        L.append(f"{sc}: found {x['found']} | reported {x['reported']} | fixed {x['fixed']}")
    if dc["unverified"]:
        L.append("unverified (excluded from the counts): " + ", ".join(dc["unverified"]))
    if dc["not-present"]:
        L.append("not present at latest release (excluded): " + ", ".join(dc["not-present"]))
    uncl = [r["id"] for r in recs if r.get("disposition") == "active" and "security" not in r]
    if uncl:
        L.append("unclassified, counted as vulnerabilities until `security` is set: " + ", ".join(uncl))
    if c["other"]:
        L.append("")
        L.append(f"Not counted: {c['other']} record(s) with another disposition.")
    return L


NO_NEWER = "no newer release (present at affected)"


def latest_label(last):
    """Display label for progression.last. The stored latest_result stays "still present" (so
    counters and older tools keep working); when the latest checked version IS the affected
    version that is shown as "no newer release", never as "still present" on a newer version."""
    res = last.get("latest_result") or "?"
    if res == "still present" and last.get("latest_version") \
            and last.get("latest_version") == last.get("control_version"):
        return NO_NEWER
    return res


def prog_cell(r):
    last = (r.get("progression") or {}).get("last")
    if not last:
        return "-"
    return f"{last.get('latest_version') or '?'} {latest_label(last)} {last.get('checked_at') or '?'}"


def row(r):
    dl = deadline(r)
    return [r["id"], r["module"], r["class"], r["severity"], stage(r),
            r["dates"].get("reported") or "-", dl.isoformat() if dl else "-",
            "yes" if is_public(r) else "no", "yes" if r["dates"].get("fixed") else "no",
            prog_cell(r)]


HEAD = ["ID", "Module", "Class", "Sev", "Stage", "Reported", "Deadline", "Public", "Fixed",
        "Progression (latest, result, checked)"]


def table(rows, md=False, head=HEAD):
    rows = [head] + rows
    if md:
        out = ["| " + " | ".join(rows[0]) + " |", "|" + "---|" * len(head)]
        out += ["| " + " | ".join(x) + " |" for x in rows[1:]]
        return "\n".join(out)
    w = [max(len(x[i]) for x in rows) for i in range(len(head))]
    return "\n".join("  ".join(c.ljust(w[i]) for i, c in enumerate(x)) for x in rows)


def due_items(recs, days):
    items, lim = [], today() + dt.timedelta(days=days)
    for r in recs:
        items += fz_verdict.due_entries(r, lim, today())
        if r["disposition"] != "active":
            continue
        dl = deadline(r)
        if dl and dl <= lim:
            items.append((dl, r["id"], f"DEADLINE ({'OVERDUE ' if dl < today() else ''}{(dl - today()).days}d): {r['title']}"))
        if is_defect(r) and not r["dates"].get("reported") and r["dates"].get("found"):
            age = (today() - d(r["dates"]["found"])).days
            if age > UNREPORTED_DEFECT_DAYS:
                items.append((d(r["dates"]["found"]) + dt.timedelta(days=UNREPORTED_DEFECT_DAYS), r["id"],
                              f"DEFECT unreported for {age}d"))
        pg = r.get("progression")
        if pg:
            ca = (pg.get("last") or {}).get("checked_at")
            if not ca:
                items.append((today(), r["id"], "PROGRESSION never checked: run fz.py progress"))
            elif (today() - d(ca)).days > STALE_PROGRESSION_DAYS:
                items.append((d(ca) + dt.timedelta(days=STALE_PROGRESSION_DAYS), r["id"],
                              f"PROGRESSION stale ({(today() - d(ca)).days}d since check): run fz.py progress"))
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
    dc = defect_counters(recs)
    L.append("## Vulnerabilities (security findings, active)\n")
    L.append(f"found {c['found']} | reproduced {c['reproduced']} | reported {c['reported']} "
             f"(in {c['libraries_reported']} libraries) | acknowledged {c['acknowledged']} | "
             f"fixed {c['fixed']} | public {c['public']}\n")
    L.append("## Defects (reproducible bugs, no security impact)\n")
    for sc in ("upstream", "first-party"):
        x = dc[sc]
        L.append(f"- {sc}: found {x['found']} | reported {x['reported']} | fixed {x['fixed']}")
    if dc["unverified"]:
        L.append("- unverified (excluded from the counts): " + ", ".join(dc["unverified"]))
    if dc["not-present"]:
        L.append("- not present at latest release (excluded): " + ", ".join(dc["not-present"]))
    L.append("")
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
        if r.get("source"):
            L.append(f"- source: {r['source']}")
        for p in r.get("fix_prs", []):
            L.append(f"- fix PR: {p['repo']}#{p['number']} {p['state']} {p['url']}"
                     + (f" ({p['note']})" if p.get("note") else ""))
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
        if r.get("signature"):
            L.append(f"- signature: {r['signature']} | crashers: {len(r.get('crashers', []))}")
        if r.get("progression"):
            L.append(f"- progression: {r['progression'].get('kind')} | latest check: {prog_cell(r)}")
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


def existing_for(recs, module, cls):
    """Records for the same module whose class matches (exact) or that share the module at all."""
    return [x for x in recs if x.get("module") == module]


def duplicate_report(module, cls, same):
    """Text for a refused `new`: the same module is already in the registry. A new record for a
    defect we already hold (KFZ-2026-086 re-found KFZ-2026-037, both the jsonschema/v6 huge-exponent
    panic) wastes the 90-day clock and hides that upstream had already fixed it."""
    lines = [f"refused: the registry already has {len(same)} record(s) for {module}:"]
    for x in same:
        mark = "  <== SAME CLASS" if x.get("class") == cls else ""
        note = (x.get("notes") or "").replace("\n", " ")[:110]
        lines.append(f"  {x['id']} [{x.get('disposition')}] class={x.get('class')} {x.get('title', '')[:70]}{mark}")
        if note:
            lines.append(f"      {note}")
    repo = "/".join(module.replace("github.com/", "").split("/")[:2])
    lines += ["",
              "Before filing: is it one of these (then `set ID disposition=duplicate` or attach the new",
              "evidence to that record)? Also search upstream, CLOSED issues included, last 6 months:",
              f"  gh search issues -R {repo} '<symptom words>' --limit 20 --json number,title,state",
              f"  gh api repos/{repo}/commits --jq '.[0:20][]|.commit.message' | head",
              "If it is a different defect, re-run with --force."]
    return "\n".join(lines)


_FINDING_PATH = re.compile(r"registry/findings/KFZ-(\d{4})-(\d+)\.json")
_open_pr_cache = {}


def open_pr_ids(year):
    """Ids already claimed by OPEN PRs of the data repo (a record file added in a PR that is not merged yet).
    Parallel intake sessions each allocate from main, so without this two of them take the same next id
    (KFZ-2026-215 was taken three times on 2026-12-07). Best effort: when the PR list cannot be read it
    warns and returns nothing, it never blocks. FZ_OPEN_PRS_JSON (a `gh pr list --json files` result)
    replaces the query; FZ_NO_OPEN_PRS=1 turns it off; FZ_DATA_REPO names the repo."""
    raw = os.environ.get("FZ_OPEN_PRS_JSON")
    if raw is None:
        if os.environ.get("FZ_NO_OPEN_PRS"):
            return set()
        if "raw" in _open_pr_cache:
            raw = _open_pr_cache["raw"]
        else:
            gh = os.environ.get("FZ_GH") or "gh"
            repo = os.environ.get("FZ_DATA_REPO", "keyorixhq/fuzz-corpus")
            try:
                p = subprocess.run([gh, "pr", "list", "-R", repo, "--state", "open", "--limit", "200",
                                    "--json", "files"], capture_output=True, text=True, timeout=45)
                raw = p.stdout if p.returncode == 0 else None
            except (OSError, subprocess.TimeoutExpired):
                raw = None
            _open_pr_cache["raw"] = raw
        if raw is None:
            print("warn: could not read open PRs of %s; the next id may collide with an unmerged record"
                  % os.environ.get("FZ_DATA_REPO", "keyorixhq/fuzz-corpus"), file=sys.stderr)
            return set()
    try:
        prs = json.loads(raw)
    except ValueError:
        return set()
    ids = set()
    for pr in prs if isinstance(prs, list) else []:
        for f in pr.get("files") or []:
            m = _FINDING_PATH.fullmatch(str(f.get("path", "")))
            if m and int(m.group(1)) == year:
                ids.add(int(m.group(2)))
    return ids


def new_record(recs, module, title, cls, scope="upstream", severity="unrated", private_path="TODO"):
    """Allocate the next id and build (not save) a record. Shared by `new` and `intake`.
    The id is above every record on disk and every record file in an open PR (see open_pr_ids)."""
    yr = today().year
    nums = [int(x["id"].split("-")[-1]) for x in recs if x["id"].startswith(f"KFZ-{yr}-")]
    nums += open_pr_ids(yr)
    fid = f"KFZ-{yr}-{(max(nums) + 1 if nums else 1):03d}"
    r = {"id": fid, "title": title, "module": module, "scope": scope, "class": cls,
         "severity": severity, "disposition": "active", "dates": {"found": today().isoformat()},
         "repro": {"private_path": private_path}, "notes": ""}
    r["_path"] = os.path.join(FDIR, f"{fid}.json")
    return r


def read_index(name):
    p = os.path.join(IDIR, name)
    if not os.path.exists(p):
        return {}
    with open(p) as f:
        return json.load(f)


def write_index(name, data):
    os.makedirs(IDIR, exist_ok=True)
    with open(os.path.join(IDIR, name), "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")


_DRAFT_SEP = "=" * 72


def disclosure_draft(r, days, fmt):
    """Render a rule-7 first-contact disclosure draft. Never opens or reads the repro file; path only."""
    today_str = today().isoformat()
    deadline_str = (today() + dt.timedelta(days=days)).isoformat()

    cwe = r.get("cwe") or ("class: " + r.get("class", "(not set)"))
    versions = r.get("versions") or "(versions not recorded — add before sending)"
    severity = r.get("severity", "(not rated)")
    fix_dir = r.get("fix_direction") or "(fix direction not sketched yet — add before sending)"
    dup_check = r.get("duplicate_check") or "(duplicate check not recorded — verify and add before sending)"

    # Repro: PATH ONLY. The file is never opened or read; only the stored path string is used.
    repro_path = (r.get("repro") or {}).get("private_path") or "(repro path not recorded)"

    fixed_at = r.get("dates", {}).get("fixed")
    if fixed_at:
        fix_status = f"Fixed upstream on {fixed_at}."
    else:
        last = (r.get("progression") or {}).get("last") or {}
        lr = last.get("latest_result")
        lv = last.get("latest_version")
        cv = last.get("control_version")
        if lr == "not reproduced" and lv:
            fix_status = (f"Not reproduced at {lv} (checked {last.get('checked_at', '?')});"
                          " may already be fixed upstream.")
        elif lr == "still present" and lv and lv == cv:
            fix_status = f"No newer release; present at {lv}."
        elif lr == "still present" and lv:
            fix_status = f"Still present at {lv} as of {last.get('checked_at', '?')}."
        else:
            fix_status = "No newer-release check on file."

    rc = r.get("reachability") or {}
    reach_parts = []
    if rc:
        kx = rc.get("keyorix", "?")
        dd = rc.get("dashdiag", "?")
        reach_parts.append(f"Our products: keyorix={kx}, dashdiag={dd}.")
        if rc.get("note"):
            reach_parts.append(rc["note"])
    reach_text = " ".join(reach_parts) if reach_parts else "(reachability not assessed — add before sending)"

    if fmt == "json":
        obj = {
            "id": r["id"],
            "title": r["title"],
            "module": r["module"],
            "cwe": cwe,
            "affected_versions": versions,
            "fix_status": fix_status,
            "severity": severity,
            "repro_path": repro_path,
            "reachability": reach_text,
            "duplicate_check": dup_check,
            "fix_direction": fix_dir,
            "disclosure_deadline": deadline_str,
            "draft_date": today_str,
            "ref": r["id"],
        }
        print(json.dumps(obj, indent=2))
        return

    lines = [
        f"DISCLOSURE DRAFT — {r['id']} — generated {today_str}",
        "Edit for tone and completeness before sending. This is a drafting aid, not an auto-send tool.",
        _DRAFT_SEP,
        "",
        f"To: [maintainer of {r['module']}]",
        f"Subject: Security issue in {r['module']}: {r['title']}",
        "",
        "--- SUMMARY ---",
        r["title"],
        "(Add a plain-language explanation of impact and trigger before sending.)",
        "",
        "--- CWE CLASS ---",
        cwe,
        "",
        "--- AFFECTED VERSIONS ---",
        versions,
        fix_status,
        "",
        "--- SEVERITY (our read, stated honestly) ---",
        severity,
        "",
        "--- REPRODUCER ---",
        f"Path (private): {repro_path}",
        "(Attach or paste the reproducer source from the path above. Do NOT paste raw input bytes.)",
        "",
        "--- REACHABILITY / SCOPE ---",
        reach_text,
        "",
        "--- DUPLICATE CHECK ---",
        dup_check,
        "",
        "--- SUGGESTED FIX DIRECTION ---",
        fix_dir,
        "",
        "--- TIMING ---",
        f"We plan to consider public disclosure on {deadline_str} ({days} days from today, {today_str}),",
        "absent a response. This is not a hard deadline; earlier coordination is welcome.",
        "",
        f"Ref: {r['id']}",
        "",
        _DRAFT_SEP,
        "DRAFT ENDS.",
    ]
    print("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("check")
    lc = sp.add_parser("lifecycle-check", help="records violating the lifecycle table (read only, never edits)")
    lc.add_argument("--day", help="YYYY-MM-DD, default today")
    l = sp.add_parser("list"); l.add_argument("--all", action="store_true")
    du = sp.add_parser("due"); du.add_argument("--days", type=int, default=30)
    sp.add_parser("counters")
    sp.add_parser("verdicts-report",
                  help="read only: closed records that say not reproducible/unknown-flaky/transient and need a verdict")
    sp.add_parser("render")
    sh = sp.add_parser("show"); sh.add_argument("id")
    dd = sp.add_parser("disclosure-draft",
                       help="render a rule-7 first-contact disclosure draft for one record (edit before sending)")
    dd.add_argument("id"); dd.add_argument("--days", type=int, default=30,
                                           help="N-day disclosure window (default 30)")
    dd.add_argument("--format", choices=["text", "json"], default="text",
                    help="output format: plain text (default) or JSON for pasting into email/issue")
    n = sp.add_parser("new")
    n.add_argument("--module", required=True); n.add_argument("--title", required=True)
    n.add_argument("--class", dest="cls", required=True)
    n.add_argument("--scope", default="upstream"); n.add_argument("--severity", default="unrated")
    n.add_argument("--force", action="store_true",
                   help="create even if a record for the same module and class already exists")
    s = sp.add_parser("set", help="set a field: set ID path=value (value parsed as JSON, empty clears)")
    s.add_argument("id"); s.add_argument("assign", nargs="+")
    rp = sp.add_parser("reported", help="record that the report was sent upstream: dates.reported, channel, next, links; prints the disclosure deadline")
    rp.add_argument("id"); rp.add_argument("--channel", required=True, help="where it went, e.g. 'GitHub private advisory on owner/repo'")
    rp.add_argument("--url", help="https URL of the report or advisory (added to links)")
    rp.add_argument("--date", help="date sent, YYYY-MM-DD (default today)")
    rp.add_argument("--followup-days", type=int, default=14, help="days until the first follow-up reminder (default 14)")
    it = sp.add_parser("intake", help="turn crasher dirs into deduplicated, reproduced records")
    it.add_argument("--crashers-root"); it.add_argument("--project"); it.add_argument("--module-dir")
    it.add_argument("--apply", action="store_true", help="write (default is dry-run)")
    it.add_argument("--dry-run", action="store_true"); it.add_argument("--no-notify", action="store_true")
    it.add_argument("--finding", metavar="DIR", help="file the crbx-fz records (schema crbx-fz.finding/v1) in DIR; needs --scope")
    it.add_argument("--scope", choices=SCOPES, help="--finding only: upstream or first-party (the engine cannot know)")
    it.add_argument("--dast", metavar="FILE", help="compare a nuclei SARIF or ZAP JSON report with the registry (dry run; --apply files new rows)")
    it.add_argument("--exceptions", metavar="FILE", help="--dast only: accepted-exceptions list (the small YAML subset, or a JSON export)")
    it.add_argument("--format", choices=["auto", "nuclei", "zap"], default="auto", help="--dast only: report format (default: detect)")
    it.add_argument("--report-path", metavar="PATH", help="--dast only: where the raw report is kept, stored as repro.private_path "
                                                          "(default: the FILE path; must be ~/proj/<name>-private/... for --apply)")
    it.add_argument("--module", default="keyorix", help="--dast only: module name of the new records (default keyorix)")
    it.add_argument("--mark-false-positive", metavar="CRASHER_DIR"); it.add_argument("--reason")
    it.add_argument("--mark-handled", metavar="CRASHER_DIR_OR_GLOB",
                    help="record dirs as handled elsewhere (one record per Fuzz function); needs --ref and --reason. "
                         "With --attach ID: link to that existing record instead, without replay")
    it.add_argument("--ref", help="ledger row text or PR number for --mark-handled")
    fz_verdict.add_arguments(it)
    it.add_argument("--no-latest", action="store_true",
                    help="skip the latest-release / default-branch replay of new upstream records (needs network; "
                         "on by default so a defect upstream already fixed is not filed as a new active record)")
    it.add_argument("--attach", metavar="ID",
                    help="link new-signature crashers to this existing record instead of creating one")
    it.add_argument("--triage", action="store_true",
                    help="run AI-T1 first-pass triage (deterministic evidence + LLM) on each new record; "
                         "requires ANTHROPIC_API_KEY; default off; never changes intake behaviour when omitted")
    it.add_argument("--wave1", action="store_true",
                    help="report only: classify the private wave-1 crashers (new / known-record / known-waived ...)")
    it.add_argument("--latest", action="store_true",
                    help="--wave1 only: also replay each crasher on the latest release (needs network): "
                         "both / pin-only (fixed upstream) / latest-only / no-repro / latest-error")
    it.add_argument("--head", action="store_true",
                    help="--wave1 only: with --latest, also replay on the default branch (implies --latest)")
    it.add_argument("--private-root", help="--wave1 only: private tree with crashers/<module>/<Func>/<ts>/ "
                                           "(default ~/proj/fuzz-upstream-wave1/private)")
    pg = sp.add_parser("progress", help="check records against the latest upstream version")
    pg.add_argument("--id"); pg.add_argument("--all", action="store_true")
    pg.add_argument("--apply", action="store_true", help="write (default is dry-run)")
    pg.add_argument("--dry-run", action="store_true"); pg.add_argument("--no-notify", action="store_true")
    pg.add_argument("--max-age-days", type=int)
    pg.add_argument("--show-control-output", action="store_true",
                    help="print scrubbed test names and PASS/FAIL for the control and latest runs")
    dh = sp.add_parser("dast-health", help="read only: last successful run and gap in hours per scan, from heartbeat.log")
    dh.add_argument("--heartbeat", metavar="PATH", required=True, help="lines: <ts> scan=<name> start=<ts> end=<ts> exit=<n> sha=<s>")
    dh.add_argument("--max-hours", type=float, default=96.0, help="alert when the last exit=0 is older (default 96, covers Fri to Mon)")
    dh.add_argument("--limit", action="append", metavar="NAME=HOURS", help="per-scan limit, repeatable (e.g. spider=200)")
    dh.add_argument("--now", help=argparse.SUPPRESS)
    cn = sp.add_parser("canaries", help="run every wave-1 canary and narrowness test; non-zero on any SKIP/FAIL")
    cn.add_argument("--inputs-root", help="checkout holding crashers/upstream-wave1/<lib-version>/ "
                                          "(default: this fuzz-corpus checkout)")
    shp = sp.add_parser("shapes", help="advisory: new signatures per wave-1 target in a window; PARK-CANDIDATE at 3+")
    shp.add_argument("--since", default="24h", help="window: N then m, h or d (default 24h)")
    shp.add_argument("--private-root", help="private tree (default ~/proj/fuzz-upstream-wave1/private)")
    wc = sp.add_parser("waiver-checklist", help="print the five artifacts a wave-1 waiver needs")
    wc.add_argument("module", help="private-tree module name, e.g. groupd or dashdiag-libs")
    wc.add_argument("func", help="Fuzz function"); wc.add_argument("signature", help="12-hex signature")
    at = sp.add_parser("attach-siblings", help="attach crasher inputs of a fuzz function that already has a record to that record (no replay)")
    at.add_argument("--crashers-root"); at.add_argument("--apply", action="store_true", help="write (default is dry-run)")
    rp = sp.add_parser("replay-inputs", help="replay the open rows of index/inputs.json on current main (verdicts come from the runner)")
    rp.add_argument("--list", action="store_true", help="print project/fn/hash/path of the inputs to replay")
    rp.add_argument("--results", metavar="FILE", help="runner output: one crasher-replay.sh line per input, prefixed '<fn> <hash>'")
    rp.add_argument("--main", help="the main commit the replay ran against (recorded)"); rp.add_argument("--apply", action="store_true")
    spr = sp.add_parser("sync-prs", help="read-only GitHub query of fix_prs[] state; --apply writes the state only")
    spr.add_argument("--id", help="one record (default: every record with fix_prs)")
    spr.add_argument("--apply", action="store_true", help="write fix_prs[].state (default is dry-run)")
    spr.add_argument("--gh", help="gh-compatible CLI (default $FZ_GH, else kgh if on PATH, else gh)")
    spr.add_argument("--from-json", metavar="FILE",
                     help="use saved `pr view --json number,state,mergedAt,url` output (a list) instead of the network")
    wt = sp.add_parser("watch", help="report only: upstream issues/commits that may already cover an active record (needs gh)")
    wt.add_argument("--id", help="one record")
    wt.add_argument("--all", action="store_true", help="also records already reported upstream (default: only unreported ones)")
    lt = sp.add_parser("latency", help="found->reported, reported->acknowledged, reported->fixed medians; silent upstreams")
    lt.add_argument("--silent-days", type=int, default=14)
    fb = sp.add_parser("found-by-proposal",
                       help="read only: propose found_by (target, tool) for active records without it, as a TSV")
    fb.add_argument("--targets-conf", action="append", metavar="FILE",
                    help="targets.conf to resolve Fuzz functions against (repeatable; default: bump-check/*/ here "
                         "and $FZ_PROJ/keyorix/scripts/fuzzing/targets.conf)")
    fb.add_argument("--out", metavar="FILE", help="write the TSV here (default stdout)")
    fb.add_argument("--all", action="store_true", help="also records that are not active")
    cv = sp.add_parser("coverage", help="per-target statement coverage table (writes COVERAGE.md with --apply)")
    cv.add_argument("--harness-dir", help="fuzz-harness checkout (default ~/proj/fuzz-harness)")
    cv.add_argument("--apply", action="store_true", help="write COVERAGE.md + index/coverage.json")
    cv.add_argument("--max-drop", type=float, default=2.0, help="percentage points; a bigger fall exits 1")
    a = ap.parse_args()
    if a.cmd == "watch":
        import fz_watch
        sys.exit(fz_watch.run_watch(sys.modules[__name__], a))
    if a.cmd == "latency":
        import fz_watch
        sys.exit(fz_watch.run_latency(sys.modules[__name__], a))
    if a.cmd == "replay-inputs":
        import fz_replay
        sys.exit(fz_replay.run(sys.modules[__name__], a))
    if a.cmd == "lifecycle-check":
        import fz_lifecycle
        sys.exit(fz_lifecycle.run(sys.modules[__name__], a))
    if a.cmd == "attach-siblings":
        import fz_attach
        sys.exit(fz_attach.run(sys.modules[__name__], a))
    if a.cmd == "sync-prs":
        import fz_prs
        sys.exit(fz_prs.run(sys.modules[__name__], a))
    if a.cmd == "found-by-proposal":
        sys.exit(fz_foundby.run(sys.modules[__name__], a))
    if a.cmd == "coverage":
        import fz_coverage
        sys.exit(fz_coverage.run(sys.modules[__name__], a))
    if a.cmd in ("shapes", "waiver-checklist"):
        import fz_wave1
        sys.exit(fz_wave1.run(sys.modules[__name__], a))
    if a.cmd == "dast-health":
        import fz_dast
        sys.exit(fz_dast.health(sys.modules[__name__], a))
    if a.cmd == "intake" and (a.exceptions or a.report_path) and not a.dast:
        ap.error("--exceptions/--report-path need --dast")
    if a.cmd == "intake" and a.dast:
        if a.apply and a.dry_run:
            ap.error("--apply and --dry-run are mutually exclusive")
        if a.finding or a.wave1 or a.mark_handled or a.mark_false_positive:
            ap.error("--dast cannot be combined with --finding, --wave1 or --mark-*")
        import fz_dast
        sys.exit(fz_dast.run(sys.modules[__name__], a))
    if a.cmd == "intake" and a.finding:
        if a.apply and a.dry_run:
            ap.error("--apply and --dry-run are mutually exclusive")
        import fz_findings
        sys.exit(fz_findings.run(sys.modules[__name__], a))
    if a.cmd == "intake" and a.scope:
        ap.error("--scope is only for --finding")
    if a.cmd == "intake" and (a.latest or a.head) and not a.wave1:
        ap.error("--latest/--head need --wave1")
    if a.cmd == "intake" and (a.wave1 or a.private_root):
        if not a.wave1:
            ap.error("--private-root needs --wave1")
        if a.apply:
            ap.error("--wave1 is report only; --apply is not supported")
        import fz_wave1
        sys.exit(fz_wave1.run(sys.modules[__name__], a))
    if a.cmd == "canaries":
        import fz_wave1
        sys.exit(fz_wave1.run(sys.modules[__name__], a))
    if a.cmd in ("intake", "progress"):
        if getattr(a, "apply", False) and getattr(a, "dry_run", False):
            ap.error("--apply and --dry-run are mutually exclusive")
        me = sys.modules[__name__]
        if a.cmd == "intake":
            import fz_intake
            sys.exit(fz_intake.run(me, a))
        import fz_progress
        sys.exit(fz_progress.run(me, a))
    recs = load()
    if a.cmd == "check":
        e, w = check(recs)
        for x in w: print("warn:", x)
        for x in e: print("ERROR:", x)
        lg = fz_verdict.legacy_ids(recs)
        if lg:
            print(f"legacy: {len(lg)} closed record(s) say not reproducible/unknown-flaky/transient with no "
                  f"verdict (closed before {fz_verdict.VERDICT_RULE_FROM}, still valid); see verdicts-report")
        print(f"{len(recs)} records, {len(e)} errors, {len(w)} warnings")
        sys.exit(1 if e else 0)
    elif a.cmd == "verdicts-report":
        print(fz_verdict.report(recs))
    elif a.cmd == "list":
        print(table([row(r) + [fz_verdict.cell(r, today())] for r in recs
                     if a.all or r["disposition"] == "active" or fz_verdict.open_state(r)],
                    head=HEAD + ["Verdict"]))
    elif a.cmd == "due":
        for dd, fid, txt in due_items(recs, a.days):
            print(dd.isoformat(), fid, txt)
    elif a.cmd == "counters":
        print("\n".join(counter_lines(recs)))
    elif a.cmd == "render":
        render(recs)
    elif a.cmd == "show":
        r = next(x for x in recs if x["id"] == a.id)
        print(json.dumps({k: v for k, v in r.items() if k != "_path"}, indent=2))
    elif a.cmd == "disclosure-draft":
        try:
            r = next(x for x in recs if x["id"] == a.id)
        except StopIteration:
            sys.exit(f"disclosure-draft: record not found: {a.id}")
        disclosure_draft(r, a.days, a.format)
    elif a.cmd == "new":
        same = existing_for(recs, a.module, a.cls)
        if same and not a.force:
            sys.exit(duplicate_report(a.module, a.cls, same))
        r = new_record(recs, a.module, a.title, a.cls, a.scope, a.severity)
        save(r); print("created", r["_path"])
    elif a.cmd == "reported":
        r = next((x for x in recs if x["id"] == a.id), None)
        if r is None:
            sys.exit(f"reported: record not found: {a.id}")
        if r.get("disposition") != "active":
            sys.exit(f"reported: {a.id} is {r.get('disposition')}, not active")
        when = a.date or today().isoformat()
        try:
            d(when)
        except ValueError:
            sys.exit(f"reported: bad --date {when!r}, want YYYY-MM-DD")
        if a.url and not a.url.startswith("https://"):
            sys.exit("reported: --url must be a full https:// URL")
        r["dates"]["reported"] = when
        r["channel"] = a.channel
        if a.url:
            links = r.setdefault("links", [])
            if not any(l.get("url") == a.url for l in links):
                links.append({"type": "report", "url": a.url, "note": f"report sent {when}"})
        fu = d(when) + dt.timedelta(days=a.followup_days)
        r["next"] = {"date": fu.isoformat(), "text": "check for a maintainer reply (fz.py watch); if none, one follow-up in the same channel"}
        save(r)
        dl = deadline(r)
        print(f"{a.id} reported {when} via {a.channel}")
        print(f"disclosure deadline: {dl.isoformat()} ({WINDOW_DAYS} days from the report date, counted conservatively; "
              f"{(dl - today()).days} days left)" if dl else "no disclosure clock: security is false (a defect), the report is tracked, nothing is embargoed")
        print(f"next: follow-up check {fu.isoformat()}; fix tracking runs weekly (fz-progress) if the record has a progression")
        print("now: python3 fz.py check && python3 fz.py render, then commit")
    elif a.cmd == "set":
        r = next(x for x in recs if x["id"] == a.id)
        for kv in a.assign:
            k, _, v = kv.partition("=")
            setpath(r, k, v)
        save(r); print("updated", a.id)


if __name__ == "__main__":
    main()
