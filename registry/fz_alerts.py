"""Alert dedupe: at most one alert per (class, target) per 24 h unless the text or the state changed.

Standard library only. State file: UTF-8 TSV, one line per (class, target), last SENT alert:
    <class> TAB <target> TAB <state> TAB <sha256(text)[:16]> TAB <sent-at, UTC ISO-8601 with Z>
Only a hash of the text is stored (never the text). A corrupt or unreadable state file means "send"
(fail open: a lost alert is worse than a repeated one). Optional decision log (TSV, append only):
    <ts> TAB <class> TAB <target> TAB <sent|suppressed>   -> input of ops/alert-volume.py

CLI (for shell callers): fz_alerts.py STATEFILE CLASS TARGET STATE [--log FILE] < text
  exit 0 = send it (and the state is recorded), exit 3 = suppress, exit 1 = usage error.
"""
import datetime as dt, hashlib, os, sys, tempfile

WINDOW = dt.timedelta(hours=24)
KEEP = dt.timedelta(days=7)  # entries older than this are dropped on write
FMT = "%Y-%m-%dT%H:%M:%SZ"


def _clean(s):
    return str(s).replace("\t", " ").replace("\n", " ").replace("\r", " ")


def digest(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def _read(path):
    out = {}
    try:
        with open(path, encoding="utf-8") as f:
            for ln in f:
                p = ln.rstrip("\n").split("\t")
                if len(p) != 5:
                    continue
                try:
                    out[(p[0], p[1])] = (p[2], p[3], dt.datetime.strptime(p[4], FMT))
                except ValueError:
                    continue
    except OSError:
        pass
    return out


def _write(path, ent, now):
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".alerts.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            for (c, t), (st, h, ts) in sorted(ent.items()):
                if now - ts <= KEEP:
                    f.write("\t".join((c, t, st, h, ts.strftime(FMT))) + "\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _log(log, now, cls, target, verdict):
    if log:
        with open(log, "a", encoding="utf-8") as f:
            f.write("\t".join((now.strftime(FMT), cls, target, verdict)) + "\n")


def should_send(statefile, cls, target, state, text, now=None, log=None):
    """True = send the alert (and record it); False = an identical alert was sent less than 24 h ago."""
    now = (now or dt.datetime.utcnow()).replace(microsecond=0)
    cls, target, state = _clean(cls), _clean(target), _clean(state)
    ent = _read(statefile)
    h = digest(text)
    prev = ent.get((cls, target))
    if prev and prev[0] == state and prev[1] == h and dt.timedelta(0) <= now - prev[2] < WINDOW:
        _log(log, now, cls, target, "suppressed")
        return False
    ent[(cls, target)] = (state, h, now)
    _write(statefile, ent, now)
    _log(log, now, cls, target, "sent")
    return True


def main(argv):
    args, log = list(argv), None
    if "--log" in args:
        i = args.index("--log")
        log = args[i + 1] if i + 1 < len(args) else None
        del args[i:i + 2]
    if len(args) != 4 or ("--log" in argv and not log):
        sys.stderr.write(__doc__.split("CLI", 1)[1] + "\n")
        return 1
    statefile, cls, target, state = args
    try:
        send = should_send(statefile, cls, target, state, sys.stdin.read(), log=log)
    except OSError as e:
        sys.stderr.write("fz_alerts: %s: sending anyway\n" % type(e).__name__)
        return 0
    return 0 if send else 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
