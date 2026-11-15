"""fz.py watch | latency.

watch    For every active upstream record on GitHub that is not reported yet (--all: also the reported ones), list issues (any state) and commits on the
         default branch since 60 days before the finding, and report the ones whose title or message
         shares at least MIN_HITS distinctive words with the record. A hit means "someone may have
         reported or fixed this already": open the link before spending the 90-day clock.
         Report only. Needs `gh` (authenticated) and network.
latency  How long upstream takes: found -> reported, reported -> acknowledged, reported -> fixed
         (medians), plus reported records still unacknowledged or unfixed past a threshold.
"""
import datetime as dt, json, re, statistics, subprocess

MIN_HITS = 2
LOOKBACK_DAYS = 60
STOP = set("""panic panics validating validate number against value values with from that this when
into does not nil dereference module version crash crashes input inputs library parser parse
parses parsing fuzz intake the and for are via only any bound error errors returns return""".split())


def gh_json(args):
    """Run `gh api ...` and parse the JSON. Returns None when gh fails (no network, no auth)."""
    try:
        out = subprocess.run(["gh", "api"] + args, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return None
    try:
        return json.loads(out.stdout)
    except ValueError:
        return None


def repo_of(module):
    """github.com/owner/name[/vN|/sub...] -> owner/name, else None."""
    m = re.match(r"^github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", module or "")
    return "%s/%s" % m.groups() if m else None


def keywords(r):
    text = "%s %s" % (r.get("title", ""), r.get("class", ""))
    words = re.findall(r"[a-z][a-z0-9_.]{3,}", text.lower())
    own = set(re.findall(r"[a-z][a-z0-9_]{2,}", (r.get("module") or "").lower()))  # owner/repo words match everything
    out = []
    for w in words:
        if w not in STOP and w not in own and w not in out:
            out.append(w)
    return out


def score(text, kws):
    t = (text or "").lower()
    return [k for k in kws if k in t]


def watch_record(fz, r, gh=gh_json):
    repo = repo_of(r.get("module"))
    kws = keywords(r)
    if not repo or len(kws) < MIN_HITS:
        return None, []
    found = fz.d(r["dates"].get("found"))
    since = (found - dt.timedelta(days=LOOKBACK_DAYS)).isoformat() + "T00:00:00Z"
    issues = gh(["repos/%s/issues?state=all&since=%s&per_page=50" % (repo, since)])
    commits = gh(["repos/%s/commits?since=%s&per_page=50" % (repo, since)])
    if issues is None and commits is None:
        return "error", []
    hits = []
    for i in issues or []:
        hit = score("%s %s" % (i.get("title", ""), (i.get("body") or "")[:600]), kws)
        if len(hit) >= MIN_HITS:
            kind = "PR" if i.get("pull_request") else "issue"
            hits.append((len(hit), "%s %s#%s [%s] %s" % (kind, repo, i["number"], i.get("state"),
                                                           (i.get("title") or "")[:80]), hit))
    for c in commits or []:
        msg = (c.get("commit") or {}).get("message", "")
        hit = score(msg, kws)
        if len(hit) >= MIN_HITS:
            hits.append((len(hit), "commit %s %s %s" % (repo, c.get("sha", "")[:9], msg.splitlines()[0][:80]), hit))
    return "ok", sorted(hits, key=lambda x: -x[0])


def run_watch(fz, a, gh=gh_json):
    recs = [r for r in fz.load() if r["disposition"] == "active" and r.get("scope") == "upstream"
            and r["dates"].get("found") and (a.all or not r["dates"].get("reported"))]
    if a.id:
        recs = [r for r in recs if r["id"] == a.id]
    flagged = errors = 0
    for r in recs:
        status, hits = watch_record(fz, r, gh)
        if status == "error":
            errors += 1
            print("error      %s: gh could not reach %s" % (r["id"], repo_of(r["module"])))
            continue
        for n, line, words in hits[:5]:
            flagged += 1
            print("candidate  %s %s  (%s)" % (r["id"], line, ", ".join(words)))
    print("watch summary: %d record(s) checked | %d candidate(s) | %d error(s). A candidate means "
          "'maybe already reported or fixed upstream': read it before relying on the 90-day clock." %
          (len(recs), flagged, errors))
    return 0


def _days(fz, r, a, b):
    da, db = r["dates"].get(a), r["dates"].get(b)
    return (fz.d(db) - fz.d(da)).days if da and db else None


def run_latency(fz, a):
    recs = [r for r in fz.load() if r.get("scope") == "upstream" and r["disposition"] in ("active", "not-reportable")]
    print("latency over %d upstream record(s):" % len(recs))
    for label, x, y in (("found -> reported", "found", "reported"),
                        ("reported -> acknowledged", "reported", "acknowledged"),
                        ("reported -> fixed", "reported", "fixed")):
        vals = [v for v in (_days(fz, r, x, y) for r in recs) if v is not None and v >= 0]
        if vals:
            print("  %-26s n=%-3d median %.1fd  mean %.1fd  max %dd" %
                  (label, len(vals), statistics.median(vals), statistics.mean(vals), max(vals)))
        else:
            print("  %-26s no data" % label)
    today = fz.today()
    silent = [(r["id"], (today - fz.d(r["dates"]["reported"])).days) for r in recs
              if r["disposition"] == "active" and r["dates"].get("reported")
              and not r["dates"].get("acknowledged") and not r["dates"].get("fixed")
              and (today - fz.d(r["dates"]["reported"])).days > a.silent_days]
    print("reported, no acknowledgement for more than %d days: %d" % (a.silent_days, len(silent)))
    for fid, age in sorted(silent, key=lambda x: -x[1])[:15]:
        print("  %s  %dd" % (fid, age))
    return 0
