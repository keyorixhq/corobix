"""Attention split for the digest: what needs a decision (`fya:`, capped) vs informational (no prefix).

Standard library only. Pure functions; nothing is sent or written here.

item = {"kind": "decision" | "info", "text": "..."}
render(items, n=5, list_location=...) returns the digest lines:
  - informational lines: text as is, never prefixed (a text that starts with `fya:` is refused);
  - decision lines: `fya: <text>`, at most n; when there are MORE than n, no individual decision line is
    printed, one line `fya: <count> items need a decision, list: <location>` replaces them (design: not N+1 messages).
"""
import datetime as dt

import fz_lifecycle

PREFIX = "fya:"
N = 5  # proposal (design section 3), not measured against real volume


def render(items, n=N, list_location="registry: fz.py lifecycle-check"):
    info, dec = [], []
    for it in items:
        kind, text = it["kind"], str(it["text"]).strip()
        if kind not in ("decision", "info"):
            raise ValueError("kind must be decision or info, got %r" % kind)
        if text.lower().startswith(PREFIX) or "\n" in text:
            raise ValueError("item text must be one line and must not carry the %s prefix itself" % PREFIX)
        (dec if kind == "decision" else info).append(text)
    lines = []
    if len(dec) > n:
        lines.append("%s %d items need a decision, list: %s" % (PREFIX, len(dec), list_location))
    else:
        lines += ["%s %s" % (PREFIX, t) for t in dec]
    return lines + info


def decision_items(recs, today, table=None):
    """Needs-decision items derivable from records: a confirmed record that is still active (not handled), an overdue
    recheck_by of a protocol target. Records without a lifecycle block yield nothing."""
    table = table or fz_lifecycle.load_table()
    out = []
    for r in recs:
        lc = r.get("lifecycle") if isinstance(r.get("lifecycle"), dict) else {}
        if lc.get("state") == "confirmed" and r.get("disposition") == "active":
            out.append({"kind": "decision", "text": "%s confirmed and not handled" % r.get("id", "?")})
        for kind, text in fz_lifecycle.record_violations(r, today, table):
            if kind == "overdue" and lc.get("protocol"):
                out.append({"kind": "decision", "text": text})
    return out
