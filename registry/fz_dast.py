"""fz.py intake --dast FILE [--apply] and fz.py dast-health --heartbeat FILE.

Brings DAST results (nuclei SARIF 2.1.0, ZAP traditional JSON report) into the registry so a DAST alert
and a fuzz finding share one signature index, one severity vocabulary and one disclosure clock.

Rows are normalised to one per distinct (tool, rule id, method, normalised path). What is never read
or stored (registry rule 2): response bodies, evidence strings, attack payloads, request/response text,
message text, query strings. Only the rule id, rule name, method, a path with ids collapsed, the rule's
own severity, CWE numbers and an instance count are kept. Standard library only.

The parsers and the YAML reader are pure functions; `run` (intake) and `health` do the I/O.
Dry run unless --apply. Never talks to the network, GitHub or the DAST host.
"""
import datetime as dt, fnmatch, hashlib, json, os, re
from urllib.parse import urlsplit

SIG_V = "dast1"
SEV_RANK = {s: i for i, s in enumerate(["unrated", "none", "informational", "low", "low-medium", "medium",
                                        "moderate", "high", "critical"])}
# SARIF `level` is coarse (nuclei maps both high and critical to error); it is the rule's own statement.
LEVEL_SEV = {"error": "high", "warning": "medium", "note": "low", "none": "informational"}
ZAP_RISK = {0: "informational", 1: "low", 2: "medium", 3: "high"}
ID_KEYS = ("id", "rule", "rule_id", "template", "template_id", "plugin", "plugin_id", "pluginid", "alert")
ROUTE_FIELDS = ("endpoint", "route", "handler", "entrypoint")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HEX = re.compile(r"[0-9a-fA-F]{20,}")
_SEG_OK = re.compile(r"[A-Za-z0-9._~:@+=,-]{1,64}")
_CWE = re.compile(r"(?i)cwe[-_ ]?(\d{1,5})")
_METHOD = re.compile(r"(?i)^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+")


class DastError(Exception):
    """Unusable input: reported as exit 2, never as clean."""


# ---------------------------------------------------------------- normalisation

def norm_path(uri):
    """URL or path -> path only (no scheme, host, query, fragment); UUIDs, numbers and long hex ids
    collapsed; anything with odd characters (a payload in the path) collapsed to {x}."""
    s = str(uri or "")
    try:
        p = urlsplit(s).path
    except ValueError:
        p = ""
    segs = []
    for seg in p.split("/"):
        if not seg:
            continue
        if _UUID.fullmatch(seg):
            segs.append("{uuid}")
        elif seg.isdigit():
            segs.append("{n}")
        elif _HEX.fullmatch(seg):
            segs.append("{hex}")
        elif _SEG_OK.fullmatch(seg):
            segs.append(seg)
        else:
            segs.append("{x}")
    return "/" + "/".join(segs)


def route_key(path):
    """Comparison key for routes: every parameter segment ({..} or :name) becomes {}."""
    out = []
    for seg in str(path).split("/"):
        out.append("{}" if (seg.startswith("{") and seg.endswith("}")) or seg.startswith(":") else seg)
    return "/".join(out).rstrip("/") or "/"


def clean_id(s):
    return re.sub(r"[^A-Za-z0-9._:-]", "_", str(s or "").strip())[:100]


def clean_name(s):
    return re.sub(r"[^A-Za-z0-9 ._:/()-]", "", str(s or "")).strip()[:80]


def signature(tool, rule, method, path):
    return hashlib.sha256(("%s|%s|%s|%s|%s" % (SIG_V, tool, rule, method, path)).encode()).hexdigest()[:12]


def _cwes(vals):
    out = set()
    for v in vals if isinstance(vals, (list, tuple, set)) else [vals]:
        out.update(int(m) for m in _CWE.findall(str(v)))
    return out


def _add(rows, tool, rule, name, method, path, sev, cwes, n):
    k = (tool, rule, method, path)
    r = rows.get(k)
    if r is None:
        rows[k] = {"tool": tool, "rule": rule, "name": name, "method": method, "path": path,
                   "severity": sev, "cwe": set(cwes), "count": n}
        return
    r["count"] += n
    r["cwe"] |= set(cwes)
    if SEV_RANK.get(sev, 0) > SEV_RANK.get(r["severity"], 0):
        r["severity"] = sev


def _finish(tool, rows, status, reason, incomplete=False):
    out = sorted(rows.values(), key=lambda r: (r["rule"], r["method"], r["path"]))
    for r in out:
        r["cwe"] = sorted(r["cwe"])
    return {"tool": tool, "status": status, "reason": reason, "incomplete": incomplete, "rows": out}


# ---------------------------------------------------------------- nuclei SARIF

def _sarif_severity(*sources):
    """First rule-declared severity among (result props, rule props, result level, rule level)."""
    for props in sources[:2]:
        p = props if isinstance(props, dict) else {}
        v = str(p.get("severity", "")).lower()
        if v in SEV_RANK and v != "unrated":
            return v
        try:
            score = float(p.get("security-severity"))
        except (TypeError, ValueError):
            score = None
        if score is not None:
            return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 \
                else "low" if score > 0 else "informational"
    for lv in sources[2:]:
        if lv is not None and str(lv).lower() in LEVEL_SEV:
            return LEVEL_SEV[str(lv).lower()]
    return "unrated"


def parse_nuclei_sarif(doc):
    """SARIF 2.1.0 -> {tool, status: findings|clean|run-failed, reason, incomplete, rows}.

    A run counts as successful only when every invocation says executionSuccessful == true. Zero results
    from a run that is not proven successful (false, absent, no invocation, no runs) is `run-failed`,
    never `clean`: the 2026-09 incident was a scan that silently scanned nothing. Message text, code
    flows and attachments are never read."""
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        raise DastError("not a SARIF document (no runs array)")
    if not doc["runs"]:
        return _finish("nuclei", {}, "run-failed", "SARIF has no runs")
    rows, total, bad = {}, 0, []
    for ri, run in enumerate(doc["runs"]):
        if not isinstance(run, dict):
            raise DastError("runs[%d] is not an object" % ri)
        invs = run.get("invocations")
        if not isinstance(invs, list) or not invs:
            bad.append("runs[%d] has no invocations" % ri)
        else:
            for inv in invs:
                if not isinstance(inv, dict) or inv.get("executionSuccessful") is not True:
                    bad.append("runs[%d] executionSuccessful is not true" % ri)
                    break
        rules = (((run.get("tool") or {}).get("driver") or {}).get("rules")) or []
        byid = {r.get("id"): r for r in rules if isinstance(r, dict)}
        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            total += 1
            rid = res.get("ruleId")
            idx = res.get("ruleIndex")
            rule = byid.get(rid) or (rules[idx] if isinstance(idx, int) and 0 <= idx < len(rules)
                                     and isinstance(rules[idx], dict) else {})
            rid = rid or rule.get("id") or "unknown-rule"
            locs = res.get("locations") or [{}]
            uri = (((locs[0] or {}).get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri")
            rprops = rule.get("properties") if isinstance(rule.get("properties"), dict) else {}
            props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
            sev = _sarif_severity(props, rprops, res.get("level"),
                                  (rule.get("defaultConfiguration") or {}).get("level"))
            name = clean_name(rule.get("name") or (rule.get("shortDescription") or {}).get("text"))
            m = str(props.get("method", "")).upper()
            method = m if re.fullmatch(r"[A-Z]{3,10}", m) else ""
            _add(rows, "nuclei", clean_id(rid), name, method, norm_path(uri), sev,
                 _cwes(rprops.get("tags") or []), 1)
    reason = "; ".join(sorted(set(bad)))
    if total == 0 and bad:
        return _finish("nuclei", rows, "run-failed", reason)
    if total == 0:
        return _finish("nuclei", rows, "clean", "every run reported executionSuccessful and no results")
    return _finish("nuclei", rows, "findings", reason, incomplete=bool(bad))


# ---------------------------------------------------------------- ZAP JSON

def _int(v, default=None):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def parse_zap_json(doc):
    """ZAP traditional JSON report (site -> alerts -> instances). Reads pluginid, name, riskcode, cweid and
    per instance uri + method only. `evidence`, `attack`, `param`, `otherinfo`, `solution`, `reference` and
    descriptions are never read, so they cannot reach a record or any output."""
    if not isinstance(doc, dict) or not isinstance(doc.get("site"), list):
        raise DastError("not a ZAP traditional JSON report (no site array)")
    if not doc["site"]:
        return _finish("zap", {}, "run-failed", "report has no site: the scan reached nothing")
    rows, total = {}, 0
    for site in doc["site"]:
        for al in (site.get("alerts") or []) if isinstance(site, dict) else []:
            if not isinstance(al, dict):
                continue
            total += 1
            rid = clean_id(al.get("pluginid") or al.get("alertRef") or "unknown-rule")
            sev = ZAP_RISK.get(_int(al.get("riskcode")), "unrated")
            cw = _int(al.get("cweid"), 0)
            cwes = {cw} if cw and cw > 0 else set()
            name = clean_name(al.get("name") or al.get("alert"))
            insts = [i for i in al.get("instances") or [] if isinstance(i, dict)] or [{}]
            for i in insts:
                m = str(i.get("method", "")).upper()
                _add(rows, "zap", rid, name, m if re.fullmatch(r"[A-Z]{3,10}", m) else "",
                     norm_path(i.get("uri")), sev, cwes, 1)
    return _finish("zap", rows, "findings" if total else "clean",
                   "" if total else "report lists a site and no alerts")


def parse(doc, fmt="auto"):
    if fmt == "auto":
        fmt = "nuclei" if isinstance(doc, dict) and "runs" in doc else "zap" if isinstance(doc, dict) and "site" in doc else ""
    if fmt == "nuclei":
        return parse_nuclei_sarif(doc)
    if fmt == "zap":
        return parse_zap_json(doc)
    raise DastError("cannot tell nuclei SARIF from ZAP JSON; pass --format nuclei|zap")


# ---------------------------------------------------------------- accepted exceptions

def _unq(s):
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        return s[1:-1]
    return s


def _strip_comment(line):
    q = None
    for i, c in enumerate(line):
        if q:
            q = None if c == q else q
        elif c in "'\"":
            q = c
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def parse_exceptions_yaml(text):
    """The small YAML subset the exceptions file uses: a list (optionally under a top-level `key:`) of
    scalars (`- rule-id`) or one-level mappings (`- id: x` then indented `path: /a/*`, `reason: ..`).
    Comments, quotes and top-level `key: value` lines are handled. Nested lists, anchors, flow style and
    multi-line scalars raise DastError (fail closed: use a JSON export instead)."""
    out, cur, dash_indent = [], None, None
    for n, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw).rstrip()
        if not line.strip() or line.strip() in ("---", "..."):
            continue
        indent = len(line) - len(line.lstrip())
        s = line.strip()
        if s.startswith("- ") or s == "-":
            if dash_indent is None:
                dash_indent = indent
            elif indent != dash_indent:
                raise DastError("exceptions line %d: nested list; supply a JSON export instead" % n)
            rest = s[1:].strip()
            m = re.match(r"^([A-Za-z_][\w-]*)\s*:\s*(.*)$", rest)
            if m and not rest.startswith(("'", '"')):
                cur = {m.group(1): _unq(m.group(2))}
                out.append(cur)
            elif rest.startswith(("{", "[")):
                raise DastError("exceptions line %d: flow style; supply a JSON export instead" % n)
            else:
                cur = None
                out.append({"id": _unq(rest)})
            continue
        m = re.match(r"^([A-Za-z_][\w-]*)\s*:\s*(.*)$", s)
        if not m:
            raise DastError("exceptions line %d: unsupported YAML; supply a JSON export instead" % n)
        if cur is not None and dash_indent is not None and indent > dash_indent:
            if m.group(2).strip() == "" or m.group(2).strip()[0] in "|>[{":
                raise DastError("exceptions line %d: nested value; supply a JSON export instead" % n)
            cur[m.group(1)] = _unq(m.group(2))
        else:
            cur = None   # top-level header or setting (`exceptions:`, `version: 1`)
    return out


def load_exceptions(path):
    """-> list of {id, path?, method?}. `.json` or text starting with [ or { is JSON, else the YAML subset."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if text.lstrip().startswith(("[", "{")):
        try:
            doc = json.loads(text)
        except ValueError as e:
            raise DastError("exceptions JSON: %s" % e)
        items = doc if isinstance(doc, list) else [x for v in doc.values() if isinstance(v, list) for x in v] \
            if isinstance(doc, dict) else []
    else:
        items = parse_exceptions_yaml(text)
    out = []
    for i, it in enumerate(items):
        if isinstance(it, (str, int)):
            it = {"id": str(it)}
        if not isinstance(it, dict):
            raise DastError("exceptions entry %d is not a string or object" % (i + 1))
        key = next((k for k in ID_KEYS if it.get(k) not in (None, "")), None)
        if key is None:
            raise DastError("exceptions entry %d has none of %s; supply a JSON export instead" % (i + 1, "/".join(ID_KEYS)))
        e = {"id": str(it[key])}
        for k in ("path", "url", "uri"):
            if it.get(k):
                e["path"] = str(it[k])
                break
        if it.get("method"):
            e["method"] = str(it["method"]).upper()
        out.append(e)
    return out


def is_accepted(row, exceptions):
    for e in exceptions:
        if e["id"] != row["rule"]:
            continue
        if e.get("method") and row["method"] and e["method"] != row["method"]:
            continue
        p = e.get("path")
        if p and not (fnmatch.fnmatchcase(row["path"], p) or fnmatch.fnmatchcase(row["path"], norm_path(p))):
            continue
        return True
    return False


# ---------------------------------------------------------------- registry comparison

def known_record(recs, sidx, sig):
    fid = (sidx or {}).get(sig)
    if fid:
        return next((x for x in recs if x.get("id") == fid), {"id": fid, "disposition": "?"})
    return next((x for x in recs if x.get("source") == "dast" and x.get("signature") == sig), None)


def _route_values(rec):
    vals = []
    for k in ROUTE_FIELDS:
        v = rec.get(k)
        vals += v if isinstance(v, list) else [v]
    return [str(v) for v in vals if isinstance(v, (str, int)) and "/" in str(v)]


def possible_duplicates(row, recs):
    """Non-DAST records with the same normalised route AND the same weakness class (CWE number, or the
    record's class equal to the rule id / a CWE tag). Reported only; nothing is merged."""
    rk = route_key(row["path"])
    want = set(row["cwe"])
    out = []
    for x in recs:
        if x.get("source") == "dast" or x.get("disposition") == "duplicate":
            continue
        if not any(route_key(norm_path(_METHOD.sub("", v))) == rk for v in _route_values(x)):
            continue
        have = _cwes([x.get("cwe", "")])
        cls = str(x.get("class", "")).lower()
        hit = sorted(want & have)
        if hit:
            why = "CWE-%d" % hit[0]
        elif cls and (cls == row["rule"].lower() or any(cls == "cwe-%d" % c for c in want)):
            why = "class %s" % cls
        else:
            continue
        out.append((x["id"], x.get("disposition"), why))
    return out


def stored_path(file, override):
    p = override or os.path.abspath(file)
    home = os.path.expanduser("~")
    return "~" + p[len(home):] if p.startswith(home + os.sep) else p


def path_allowed(fz, p):
    return any(a in p for a in fz.ALLOWED_REPRO) or bool(fz.PRIVATE_REPRO.match(p))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def build(fz, recs, row, module, report_path, report_sha, tool_label):
    title = "DAST %s: %s on %s %s" % (row["tool"], row["name"] or row["rule"], row["method"] or "*", row["path"])
    rec = fz.new_record(recs, module, title, "dast-" + row["rule"], scope="first-party",
                        severity=row["severity"], private_path=report_path)
    rec["source"] = "dast"
    rec["signature"] = signature(row["tool"], row["rule"], row["method"], row["path"])
    rec["repro"]["report_sha256"] = report_sha
    if row["cwe"]:
        rec["cwe"] = "CWE-%d" % row["cwe"][0]
    rec["dast"] = {"tool": row["tool"], "rule": row["rule"], "method": row["method"], "path": row["path"],
                   "instances": row["count"], "signature_v": SIG_V}
    rec["next"] = {"date": (fz.today() + dt.timedelta(days=2)).isoformat(),
                   "text": "triage: confirm, or accept it in accepted-exceptions.yaml"}
    rec["notes"] = ("Filed by DAST intake from a %s report (%d instance%s). Severity is the rule's own, not ours. "
                    "No response body, evidence or payload is stored; the raw report is at repro.private_path. "
                    "Not yet reviewed by a person." % (tool_label, row["count"], "" if row["count"] == 1 else "s"))
    return rec


def run(fz, a):
    if a.scope:
        print("--scope is not used with --dast (records are always first-party)")
        return 2
    try:
        with open(a.dast, "rb") as f:
            raw = f.read()
        doc = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as e:
        print("dast intake: cannot read %s: %s" % (a.dast, e))
        return 2
    try:
        res = parse(doc, a.format)
        exceptions = load_exceptions(a.exceptions) if a.exceptions else []
    except (DastError, OSError) as e:
        print("dast intake: %s" % e)
        return 2
    sha = hashlib.sha256(raw).hexdigest()
    rpath = stored_path(a.dast, a.report_path)
    print("%s: %s report, %d row(s), %d exception(s) loaded%s" % (
        os.path.basename(a.dast), res["tool"], len(res["rows"]), len(exceptions), "" if a.apply else " (dry run)"))
    if res["status"] == "run-failed":
        print("run-failed  %s: %s" % (res["tool"], res["reason"]))
        print("nothing compared or written: a scan that did not run is not a clean scan")
        return 3
    if res["incomplete"]:
        print("warning     run not proven successful (%s); results below are partial" % res["reason"])
    if res["status"] == "clean":
        print("clean       %s: %s" % (res["tool"], res["reason"]))
    if a.apply and not path_allowed(fz, rpath):
        print("dast intake: stored report path %s is not an allowed repro location; pass --report-path "
              "~/proj/<name>-private/... (nothing written)" % rpath)
        return 2
    recs = fz.load()
    sidx = fz.read_index("signatures.json")
    counts = {"new": 0, "known-record": 0, "accepted": 0}
    for row in res["rows"]:
        sig = signature(row["tool"], row["rule"], row["method"], row["path"])
        if is_accepted(row, exceptions):
            print("accepted      %s %s %s" % (row["rule"], row["method"] or "*", row["path"]))
            counts["accepted"] += 1
            continue
        old = known_record(recs, sidx, sig)
        if old:
            print("known-record  %s  %s %s %s [%s]" % (old["id"], row["rule"], row["method"] or "*", row["path"], old.get("disposition")))
            counts["known-record"] += 1
            continue
        rec = build(fz, recs, row, a.module, rpath, sha, res["tool"])
        print("new           %s %s %s sev=%s x%d sig=%s" % (row["rule"], row["method"] or "*", row["path"],
                                                           row["severity"], row["count"], rec["signature"]))
        for fid, disp, why in possible_duplicates(row, recs):
            print("              possible-duplicate %s [%s] same route and %s (not merged)" % (fid, disp, why))
        if a.apply:
            fz.save(rec)
            sidx[rec["signature"]] = rec["id"]
            print("              -> %s" % rec["id"])
        recs.append(rec)
        counts["new"] += 1
    if a.apply and counts["new"]:
        fz.write_index("signatures.json", sidx)
    print("%d new, %d known-record, %d accepted%s" % (counts["new"], counts["known-record"], counts["accepted"],
                                                      "" if a.apply else "; dry run, --apply writes records"))
    return 0


# ---------------------------------------------------------------- heartbeat

_HB = re.compile(r"^(?P<ts>.+?)\s+scan=(?P<scan>\S+)(?P<rest>.*)$")
_KV = re.compile(r"(\w+)=(\S*)")


def parse_ts(s):
    s = str(s).strip().strip("[]")
    if re.fullmatch(r"\d{9,11}(\.\d+)?", s):
        return dt.datetime.fromtimestamp(float(s), dt.timezone.utc)
    try:
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        try:
            t = dt.datetime.strptime(re.sub(r"\s+", " ", s), "%a %b %d %H:%M:%S %Z %Y")
        except ValueError:
            return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def parse_heartbeat(text):
    """Lines `<ts> scan=<name> start=<ts> end=<ts> exit=<n> sha=<s>` -> (runs, malformed line numbers)."""
    runs, bad = [], []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = _HB.match(line.strip())
        kv = dict(_KV.findall(m.group("rest"))) if m else {}
        ts = parse_ts(m.group("ts")) if m else None
        code = _int(kv.get("exit"))
        if not m or ts is None or code is None:
            bad.append(n)
            continue
        end = parse_ts(kv["end"]) if kv.get("end") else None
        runs.append({"scan": m.group("scan"), "ts": ts, "end": end or ts, "exit": code, "sha": kv.get("sha", "")})
    return runs, bad


def summarise(runs, now, default_limit, limits):
    out = []
    for scan in sorted({r["scan"] for r in runs}):
        rs = sorted((r for r in runs if r["scan"] == scan), key=lambda r: r["end"])
        ok = [r for r in rs if r["exit"] == 0]
        gap = (now - ok[-1]["end"]).total_seconds() / 3600 if ok else None
        lim = limits.get(scan, default_limit)
        out.append({"scan": scan, "runs": len(rs), "last": rs[-1], "last_ok": ok[-1] if ok else None, "gap": gap,
                    "failed_since_ok": len([r for r in rs if not ok or r["end"] > ok[-1]["end"]]) if ok else len(rs),
                    "limit": lim, "alert": gap is None or gap > lim})
    return out


def health(fz, a):
    try:
        with open(a.heartbeat, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as e:
        print("dast-health: cannot read %s: %s" % (a.heartbeat, e))
        return 2
    limits = {}
    for kv in a.limit or []:
        k, _, v = kv.partition("=")
        try:
            limits[k] = float(v)
        except ValueError:
            print("dast-health: --limit wants NAME=HOURS, got %r" % kv)
            return 2
    now = parse_ts(a.now) if a.now else dt.datetime.now(dt.timezone.utc)
    if now is None:
        print("dast-health: --now is not a timestamp")
        return 2
    runs, bad = parse_heartbeat(text)
    print("%s: %d run line(s), %d malformed%s" % (os.path.basename(a.heartbeat), len(runs), len(bad),
          " (lines %s)" % ",".join(map(str, bad[:10])) if bad else ""))
    if not runs:
        print("ALERT no valid heartbeat line: no DAST run is on record")
        return 1
    rc = 0
    for s in summarise(runs, now, a.max_hours, limits):
        ok = s["last_ok"]
        print("%s scan=%s last-ok=%s gap=%s limit=%gh runs=%d failed-since-ok=%d last-exit=%d%s" % (
            "ALERT" if s["alert"] else "ok   ", s["scan"],
            ok["end"].strftime("%Y-%m-%dT%H:%M:%SZ") if ok else "never",
            "%.1fh" % s["gap"] if s["gap"] is not None else "n/a", s["limit"], s["runs"],
            s["failed_since_ok"], s["last"]["exit"], " sha=%s" % ok["sha"][:12] if ok and ok["sha"] else ""))
        rc = 1 if s["alert"] else rc
    return rc
