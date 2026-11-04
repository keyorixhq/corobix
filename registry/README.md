# Findings registry

One JSON file per finding in `findings/` (`KFZ-<year>-<nnn>.json`). This is the single source of truth for found / reproduced / reported / acknowledged / fixed / public. Everything else (ledger tables, timeline docs, talk counters, deadline lists) is generated from it with `fz.py`. Nothing here is public: do not copy this directory to a public repo.

## Rules
1. Dates are the truth. Stage, deadline and counters are derived, never typed by hand.
2. **NEVER STORE CRASH BYTES.** No payloads, minimized inputs or byte/string literals in a record, note, commit, log excerpt or message. Store only the PRIVATE PATH of the reproducer (`repro.private_path`), hashes, failure class, function names and pass/fail. `intake` and `progress` filter all `go test` output (`fz_scrub.py`): lines starting with `go test fuzz v1` and lines with quoted literals are dropped, the rest truncated to 160 characters, and only ids, versions and results are printed.
3. One record per distinct defect. Duplicate reports of the same defect get `disposition: duplicate`.
4. Disposition: `active` (counted), `not-reportable` (e.g. maintainer already fixed it before we found it), `withdrawn`, `duplicate`, `false-positive` (stale or noise crasher; requires a note). Only `active` records are counted.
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
python3 fz.py intake [--crashers-root P] [--project X] [--module-dir D] [--attach ID] [--apply] [--no-notify]
python3 fz.py intake --mark-false-positive crashers/<project>/<...> --reason TEXT [--apply]
python3 fz.py progress (--id KFZ-... | --all) [--max-age-days N] [--apply] [--no-notify]
python3 -m unittest discover -s tests -t tests    # run from registry/
```
Values for `set` are parsed as JSON, so strings need inner quotes. An empty value clears a field.

`intake` and `progress` are dry-run unless `--apply` is given. `FZ_ROOT` / `FZ_REPO` override the registry and repo roots (used by the tests).

### intake
For each crasher dir not yet in `index/crashers.json` (children of any `Fuzz*` dir under `crashers/`; `upstream-wave1` is skipped):
1. Find the runnable harness: the module under `harnesses/` whose `_test.go` declares the Fuzz function, or `--module-dir`. Otherwise the crasher is reported `unmapped` (e.g. keyorix and dashdiag crashers, whose harness lives in another repo).
2. Copy the harness module to a temp dir, drop the input into `testdata/fuzz/<Fn>/`, replay it 3 times (`go test -run '^Fn$/^<name>$'`).
3. Classify from scrubbed output: `panic` (nil-dereference, index-slice-out-of-range, runtime-error, other), `timeout`, `bounded-allocation`, `oracle`, `harness-error`, `unknown`.
4. Signature: first 12 hex of sha256 of `class|subtype|` plus the first 3 frames that are not runtime/testing/reflect/the harness package/a `_test.go` file, as `package.Function` (no lines, addresses or module versions). Frameless failures use the Fuzz function name instead.
5. Known signature (`index/signatures.json`): the crasher is appended to that record's `crashers`. Otherwise a record is created through the same code path as `fz.py new` (severity `unrated`, `dates.found` today, `dates.reproduced` only if 3/3, `next` = triage in 2 days). 0-2 of 3 gets a `-flaky` class suffix and no reproduced date.
6. A neutral one-line summary is printed per new record (and POSTed to `$NTFY_TOPIC` with `--apply`). Never any input content.

`--attach ID` links new-signature crashers to an existing record instead of creating one (use for defects already tracked).

### progress
For each active record with a `progression` block:
- `go-test`: resolve `@latest`, download the latest and the affected version, copy each tree to a temp dir, add `test_file` (into `progression.package`, default the module root), run `test_name`. The CONTROL run on the affected version goes first; if it does not reproduce, the result is `inconclusive: control failed` and nothing else is concluded.
- `script`: run the script; exit 0 = not reproduced, 2 = reproduced, other = error.
- Only `progression.last` is written. `dates.fixed` is never set automatically: on `not reproduced` a suggestion is printed. A record that already has `dates.fixed` and reproduces at a newer version prints an ALERT (exit status 2, ntfy if configured).
- `due` flags a progression never checked or last checked more than 14 days ago; `render` shows latest version, result and checked date.

## Workflow: crasher appears -> intake -> triage -> report
1. The rig rotates and pushes crashers to `crashers/`.
2. `fz.py intake` (dry-run, then `--apply`). Look at `unmapped` and `-flaky` lines.
3. Triage the new record: set `severity`, `scope`, `reachability`; mark noise with `--mark-false-positive`.
4. Report (manual, never automatic): set `dates.reported`, `channel`, `advisory`, `next`.
5. `fz.py progress --apply` runs weekly (see RUNBOOK-scheduling.md) and tells you when upstream appears fixed or regresses.

## Record fields
id, title, module, versions, scope (upstream|first-party), class, severity, disposition, dates{found,reproduced,reported,acknowledged,fixed}, channel, advisory[{id,visibility,url}], cve, go_id, public_proof[], credit{status,note}, reachability{keyorix,dashdiag,note}, guard, repro{private_path,regression_test}, deadline_override, next{date,text}, notes.

Optional (intake / progress):
- `signature`: 12-hex crash signature. `crashers`: repo-relative crasher dirs linked to the record.
- `progression`: `{kind: "go-test"|"script", module, affected_version, test_file, test_name, package?, script, last{checked_at, latest_version, control_version, control_result, latest_result, note}}`. `last` is written by `progress`; the rest is configured by hand with `fz.py set`.
- Index files (tool-maintained, committed): `index/crashers.json` (crasher dir -> record id), `index/signatures.json` (signature -> record id).

## When something happens
- Filed a report: set `dates.reported`, `channel`, `advisory`, `next`.
- Maintainer replied: set `dates.acknowledged`.
- Upstream fixed it: set `dates.fixed`; run the repro against the fixed version; make sure a regression test exists.
- Published advisory / vulndb / CVE: add to `public_proof`, set `cve` / `go_id`.
- Then `python3 fz.py check && python3 fz.py render`.
