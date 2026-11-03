# Findings registry

One JSON file per finding in `findings/` (`KFZ-<year>-<nnn>.json`). This is the single source of truth for found / reproduced / reported / acknowledged / fixed / public. Everything else (ledger tables, timeline docs, talk counters, deadline lists) is generated from it with `fz.py`. Nothing here is public: do not copy this directory to a public repo.

## Rules
1. Dates are the truth. Stage, deadline and counters are derived, never typed by hand.
2. Never store crash bytes, payloads or minimized inputs in a record. Store only the PRIVATE PATH of the reproducer (`repro.private_path`) and the path of its regression test.
3. One record per distinct defect. Duplicate reports of the same defect get `disposition: duplicate`.
4. Disposition: `active` (counted), `not-reportable` (e.g. maintainer already fixed it before we found it), `withdrawn`, `duplicate`. Only `active` records are counted.
5. "Public" means a public proof exists (`public_proof` URLs): a published advisory, a vulndb issue, a CVE. A private advisory is not public.
6. Disclosure clock: 90 days from `dates.reported`, counted conservatively from the report date even though the window is meant to start at acknowledgement. Override with `deadline_override`. No deadline once public or fixed.

## Lifecycle (derived from dates)
found -> reproduced -> reported -> acknowledged -> fixed. Public is a separate flag.

## Commands
```
python3 fz.py check              # validate records (run before every commit)
python3 fz.py list [--all]       # table
python3 fz.py due [--days 30]    # deadlines and next actions, overdue first
python3 fz.py counters           # talk counters
python3 fz.py show KFZ-2026-004
python3 fz.py new --module M --title T --class C   # new record, found = today
python3 fz.py set KFZ-2026-004 dates.acknowledged='"2026-11-12"' next.date='"2026-11-20"'
python3 fz.py set KFZ-2026-004 cve='"CVE-2026-XXXXX"'
python3 fz.py render             # writes VIEW.md (generated, do not edit)
```
Values for `set` are parsed as JSON, so strings need inner quotes. An empty value clears a field.

## Record fields
id, title, module, versions, scope (upstream|first-party), class, severity, disposition, dates{found,reproduced,reported,acknowledged,fixed}, channel, advisory[{id,visibility,url}], cve, go_id, public_proof[], credit{status,note}, reachability{keyorix,dashdiag,note}, guard, repro{private_path,regression_test}, deadline_override, next{date,text}, notes.

## When something happens
- Filed a report: set `dates.reported`, `channel`, `advisory`, `next`.
- Maintainer replied: set `dates.acknowledged`.
- Upstream fixed it: set `dates.fixed`; run the repro against the fixed version; make sure a regression test exists.
- Published advisory / vulndb / CVE: add to `public_proof`, set `cve` / `go_id`.
- Then `python3 fz.py check && python3 fz.py render`.
