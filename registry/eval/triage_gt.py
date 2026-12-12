"""Triage ground-truth set, part 1: case format, validator, deterministic split, frozen-part ledger.

Standard library only. Reads files it is given; the ledger is the only file it appends to.
Design: docs/design/2026-12-10-triage-ground-truth-set.md. Invariants: INVARIANTS.d/.

Case (one JSON object per line, schema "triage-gt/1"):
  schema, id, input_hash, snapshot_sha256, snapshot{created, commit, function, oracle, budget{}, log_excerpt},
  labels{verdict, cause, label_date, label_source, weak, label_version[, change_reason]}[, synthetic]
The model input is built ONLY from `model_input(case)` = id + input_hash + snapshot.
"""
import datetime
import fcntl
import hashlib
import json
import os
import re
import sys

SCHEMA = "triage-gt/1"
VERDICTS = ("real", "false-positive", "handled-elsewhere", "not-reportable")
PRED_VERDICTS = VERDICTS + ("needs-human",)
CAUSES = ("O-SPEC", "O-GAP", "O-SYS", "B-CAL", "H-GEN", "R-ENV", "P-OK", "FIX", "UNK")
LABEL_SOURCES = ("human-review", "replay", "fix-commit")
SNAPSHOT_KEYS = ("created", "commit", "function", "oracle", "budget", "log_excerpt")
CASE_KEYS = ("schema", "id", "input_hash", "snapshot_sha256", "snapshot", "labels", "synthetic")
LABEL_KEYS = ("verdict", "cause", "label_date", "label_source", "weak", "label_version", "change_reason")
MAX_LOG = 4000

# Names that only exist after the record was created. Any key (at any depth) matching is a leak.
_POST_KEY = re.compile(r"(?i)disposition|cause|review|verdict|label|final|resolution|outcome|status")
# Values that name a label (heuristic; cannot catch paraphrases).
_POST_VALUE = re.compile(
    r"\b(?:O-SPEC|O-GAP|O-SYS|B-CAL|H-GEN|R-ENV|P-OK)\b"
    r"|(?i:\bdisposition\b|\bcause code\b|\bfalse[- ]positive\b|\bhandled[- ]elsewhere\b|\bnot[- ]reportable\b)")
_HASH = re.compile(r"^sha256:[0-9a-f]{64}$")
_VERSION = re.compile(r"^[A-Za-z0-9._-]+$")
FROZEN_PERMILLE = 3077  # 20/65 of 10000 buckets; fixed for the life of triage-gt-v1


class GTError(Exception):
    pass


class LedgerRefused(GTError):
    pass


def snapshot_hash(snapshot):
    blob = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(blob).hexdigest()


def model_input(case):
    """What a model (or any system under test) may see: id, input hash, snapshot. Never labels."""
    return {"id": case["id"], "input_hash": case["input_hash"], "snapshot": case["snapshot"]}


def _date(s):
    if not isinstance(s, str) or not re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        raise ValueError(s)
    return datetime.date.fromisoformat(s)


def _scan_leak(obj, path, errs):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if _POST_KEY.search(str(k)):
                errs.append("%s.%s: post-creation field in model input" % (path, k))
            _scan_leak(v, "%s.%s" % (path, k), errs)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _scan_leak(v, "%s[%d]" % (path, i), errs)
    elif isinstance(obj, str):
        m = _POST_VALUE.search(obj)
        if m:
            errs.append("%s: value names a label (%r): post-creation text in model input" % (path, m.group(0)))


def validate_case(case):
    """Return a list of error strings (empty = valid). Strict: unknown keys are errors."""
    errs = []
    if not isinstance(case, dict):
        return ["case is not an object"]
    for k in case:
        if k not in CASE_KEYS:
            errs.append("unknown top-level key %r (would leak into a model input built from 'everything but labels')" % k)
    if case.get("schema") != SCHEMA:
        errs.append("schema must be %r" % SCHEMA)
    cid = case.get("id")
    if not isinstance(cid, str) or not re.match(r"^[A-Za-z0-9._-]+$", cid):
        errs.append("id must match [A-Za-z0-9._-]+")
    if case.get("synthetic") is not None:
        if case["synthetic"] is not True:
            errs.append("synthetic, when present, must be true")
        elif not (isinstance(cid, str) and cid.startswith("SYN-")):
            errs.append("synthetic case id must start with SYN-")
    elif isinstance(cid, str) and cid.startswith("SYN-"):
        errs.append("id starts with SYN- but case is not marked synthetic")
    if not (isinstance(case.get("input_hash"), str) and _HASH.match(case["input_hash"])):
        errs.append("input_hash must be sha256:<64 hex>")

    snap = case.get("snapshot")
    created = None
    if not isinstance(snap, dict):
        errs.append("snapshot must be an object")
    else:
        _scan_leak(snap, "snapshot", errs)
        for k in snap:
            if k not in SNAPSHOT_KEYS:
                errs.append("snapshot.%s: not an allowed snapshot field %s" % (k, list(SNAPSHOT_KEYS)))
        for k in SNAPSHOT_KEYS:
            if k not in snap:
                errs.append("snapshot.%s missing" % k)
        for k in ("commit", "function", "oracle"):
            if k in snap and not (isinstance(snap[k], str) and snap[k]):
                errs.append("snapshot.%s must be a non-empty string" % k)
        if "log_excerpt" in snap:
            le = snap["log_excerpt"]
            if not isinstance(le, str):
                errs.append("snapshot.log_excerpt must be a string")
            elif len(le) > MAX_LOG:
                errs.append("snapshot.log_excerpt longer than %d" % MAX_LOG)
        if "budget" in snap:
            b = snap["budget"]
            if not isinstance(b, dict) or any(
                    isinstance(v, bool) or not isinstance(v, (int, float)) for v in b.values()):
                errs.append("snapshot.budget must be an object of numbers")
        if "created" in snap:
            try:
                created = _date(snap["created"])
            except ValueError:
                errs.append("snapshot.created must be YYYY-MM-DD")
        sh = case.get("snapshot_sha256")
        if sh != snapshot_hash(snap):
            errs.append("snapshot_sha256 does not match the snapshot")

    lab = case.get("labels")
    if not isinstance(lab, dict):
        errs.append("labels must be an object")
        return errs
    for k in lab:
        if k not in LABEL_KEYS:
            errs.append("labels.%s: unknown label field" % k)
    cause = lab.get("cause")
    if cause not in CAUSES:
        errs.append("labels.cause must be one of %s" % list(CAUSES))
    if lab.get("verdict") not in VERDICTS and not (cause == "UNK" and lab.get("verdict") is None):
        errs.append("labels.verdict must be one of %s (null only for cause UNK)" % list(VERDICTS))
    if lab.get("label_source") not in LABEL_SOURCES:
        errs.append("labels.label_source must be one of %s" % list(LABEL_SOURCES))
    if not isinstance(lab.get("weak"), bool):
        errs.append("labels.weak must be true or false")
    elif lab["weak"] and lab.get("label_source") not in ("replay", "human-review"):
        errs.append("a weak label rests on a replay or a review")
    lv = lab.get("label_version")
    if isinstance(lv, bool) or not isinstance(lv, int) or lv < 1:
        errs.append("labels.label_version must be an integer >= 1")
    elif lv > 1 and not (isinstance(lab.get("change_reason"), str) and lab["change_reason"].strip()):
        errs.append("label_version > 1 requires a non-empty labels.change_reason")
    try:
        ld = _date(lab.get("label_date"))
        if created is not None and ld < created:
            errs.append("labels.label_date is before snapshot.created")
    except ValueError:
        errs.append("labels.label_date must be YYYY-MM-DD")
    return errs


def load_cases(path, allow_synthetic=True):
    """Parse and validate a case file. Raises GTError listing every problem (line numbers)."""
    cases, errs, seen = [], [], set()
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                c = json.loads(line)
            except ValueError as e:
                errs.append("line %d: not JSON (%s)" % (n, e))
                continue
            for e in validate_case(c):
                errs.append("line %d (%s): %s" % (n, c.get("id") if isinstance(c, dict) else "?", e))
            if isinstance(c, dict):
                if not allow_synthetic and c.get("synthetic"):
                    errs.append("line %d: synthetic case in a file that forbids synthetic cases" % n)
                if c.get("id") in seen:
                    errs.append("line %d: duplicate id %s" % (n, c.get("id")))
                seen.add(c.get("id"))
            cases.append(c)
    if errs:
        raise GTError("\n".join(errs))
    return cases


# ---- split ---------------------------------------------------------------------------------------

def split_of(record_id):
    """'frozen' or 'dev'. A pure function of the record id: adding cases never moves an existing one."""
    h = hashlib.sha256(("triage-gt-split/1\n" + record_id).encode("utf-8")).digest()
    bucket = int.from_bytes(h[:8], "big") % 10000
    return "frozen" if bucket < FROZEN_PERMILLE else "dev"


def split_report(cases):
    """Per cause code: dev / frozen counts, and the causes absent from a part (stratification is by
    expectation, not by construction; this is where a lopsided split shows)."""
    table = {}
    for c in cases:
        row = table.setdefault(c["labels"]["cause"], {"dev": 0, "frozen": 0})
        row[split_of(c["id"])] += 1
    flags = ["cause %s has no case in the %s part" % (k, p)
             for k, row in sorted(table.items()) for p in ("dev", "frozen") if row[p] == 0]
    return table, flags


# ---- frozen-part ledger ---------------------------------------------------------------------------

def _read_ledger(f):
    f.seek(0)
    out = []
    for n, line in enumerate(f, 1):
        if not line.strip():
            continue
        try:
            e = json.loads(line)
            out.append(e["prompt_version"])
        except (ValueError, KeyError, TypeError):
            raise LedgerRefused("ledger line %d unreadable: refusing (fail closed)" % n)
    return out


def claim_frozen(ledger_path, prompt_version, gt_name, part, n_pred, preds_sha256, today):
    """Record that `prompt_version` scores the frozen part. Refuses a second claim of the same version.
    The entry is written BEFORE any score is computed, so a crash after this call still counts."""
    if not isinstance(prompt_version, str) or not _VERSION.match(prompt_version):
        raise LedgerRefused("prompt version must match [A-Za-z0-9._-]+")
    fd = os.open(ledger_path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)
    with os.fdopen(fd, "a+", encoding="utf-8") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        if prompt_version in _read_ledger(f):
            raise LedgerRefused("prompt version %r has already scored the frozen part (ledger %s); "
                                "a new score needs a new prompt version" % (prompt_version, ledger_path))
        f.write(json.dumps({"prompt_version": prompt_version, "gt_file": gt_name, "part": part,
                            "date": today.isoformat(), "n_predictions": n_pred,
                            "predictions_sha256": preds_sha256}, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())


def main(argv):
    if len(argv) >= 3 and argv[1] in ("validate", "split"):
        no_syn = "--no-synthetic" in argv
        try:
            cases = load_cases(argv[2], allow_synthetic=not no_syn)
        except GTError as e:
            print("INVALID\n" + str(e))
            return 1
        if argv[1] == "validate":
            print("OK %d cases" % len(cases))
            return 0
        table, flags = split_report(cases)
        tot = {"dev": 0, "frozen": 0}
        for k in sorted(table):
            print("%-7s dev %2d  frozen %2d" % (k, table[k]["dev"], table[k]["frozen"]))
            for p in tot:
                tot[p] += table[k][p]
        print("total   dev %2d  frozen %2d" % (tot["dev"], tot["frozen"]))
        for fl in flags:
            print("FLAG", fl)
        return 0
    if len(argv) == 3 and argv[1] == "assign":
        print(split_of(argv[2]))
        return 0
    print("usage: triage_gt.py validate|split FILE [--no-synthetic] | assign ID")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
