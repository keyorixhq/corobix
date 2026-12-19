# Findings registry

One JSON file per finding in `findings/` (`KFZ-<year>-<nnn>.json`). This is the single source of truth for found / reproduced / reported / acknowledged / fixed / public. Everything else (ledger tables, timeline docs, talk counters, deadline lists) is generated from it with `fz.py`. Nothing here is public: do not copy this directory to a public repo.

## Rules
1. Dates are the truth. Stage, deadline and counters are derived, never typed by hand.
2. **NEVER STORE CRASH BYTES.** No payloads, minimized inputs or byte/string literals in a record, note, commit, log excerpt or message. Store only the PRIVATE PATH of the reproducer (`repro.private_path`), hashes, failure class, function names and pass/fail. `intake` and `progress` filter all `go test` output (`fz_scrub.py`): lines starting with `go test fuzz v1` and lines with quoted literals are dropped, the rest truncated to 160 characters, and only ids, versions and results are printed.
3. One record per distinct defect. Duplicate reports of the same defect get `disposition: duplicate`.
4. Disposition: `active` (counted), `not-reportable` (e.g. maintainer already fixed it before we found it), `withdrawn`, `duplicate`, `false-positive` (stale or noise crasher; requires a note), `handled-elsewhere` (fixed or triaged outside the registry; requires `ref`, a ledger row text or PR number, and a note; counted nowhere). Only `active` records are counted. **A not-reproducible verdict states method, commit, function and class, and expires.** A `false-positive` or `handled-elsewhere` record whose notes or class say not reproducible, unknown-flaky or transient (or rest on a passing replay or on a match that was not replayed) carries a `verdict` block (see "Verdict" below). `unknown-flaky` is a state with a `recheck_by` date, not a final answer: a warm replay of one stored input cannot show a failure that needs a cold process, load or timing.
5. "Public" means a public proof exists (`public_proof` URLs): a published advisory, a vulndb issue, a CVE. A private advisory is not public.
6. Disclosure clock: 90 days from `dates.reported`, counted conservatively from the report date even though the window is meant to start at acknowledgement. Override with `deadline_override`. No deadline once public or fixed.
7. **First private-channel message carries everything, in one shot** — never drip-feed details across a back-and-forth. Include: a plain-language summary of the bug and its impact; CWE class; affected version(s), with a note on whether a newer release or branch already fixes it; our own severity read, stated honestly even when it's "low/none for us" so the message doesn't read as more urgent than it is; a runnable minimal reproducer; an honest reachability/scope section (what does and doesn't trigger it, and our own products' exposure if relevant); the duplicate check we ran and its result; a suggested fix direction (sketch, not a patch, unless we have one); and an explicit timing line with a concrete number of days (default 30, per `claude/2026-09-18-crewjam-saml-private-advisories.md`'s GHSA precedent) after which we'll consider public disclosure absent a response — never "no deadline, whenever works for you": an open-ended ask gives the maintainer no reason to prioritize it. The goal is zero follow-up emails needed for the maintainer to triage and fix; asking them to request missing information is a sign the first message was incomplete. **Attach or paste everything that could help the maintainer, so they never have to ask and Andrei never has to answer a follow-up:** the full stack trace or complete program output verbatim (for a Go fatal error such as a stack overflow, the runtime trace with the repeating frame cycle shown, not a one-line summary), the exact Go version, OS and architecture, the exact command line and module pins (`go.mod` / `go get pkg@version`) used to reproduce, the complete reproducer source as an attached file (plus a zip when it has more than one file), expected versus actual behaviour, how deterministic it is (every run, or a depth/size threshold per platform), any fuzz corpus entry or input that triggers it, a patch and a failing-then-passing test when we have one, and logs. Remove only our own local paths (home directory, scratch dirs) and secrets. This applies to every private channel (private GitHub advisory, email, private reporting form); a form without attachments gets the files pasted into a comment. Rule 2 (never store crash bytes) governs what we keep in the registry and its notes, not what we send a maintainer privately; what goes into a PUBLIC issue is decided separately, per finding. Found 2026-11-18 (KFZ-2026-156): the first email to the jsonschema/v6 maintainer had no stack trace, and he replied "Where is the stacktrace???" within hours. Generate the first draft with `fz.py disclosure-draft ID` (see Commands), then edit for tone and add attachments before sending. This command is a drafting aid, never an auto-send tool.

8. **Making a report easy to accept (checklist before anything is sent; found 2026-11-18 from KFZ-2026-156 and KFZ-2026-021).** (a) Never write "available on request", "I can attach it", "the diff is in the first comment" or "I can send a zip": send it in the same message. (b) The fix goes in full, as pasted `git format-patch` output in a fenced block that applies with `git am` on a named upstream commit; never refer to a local branch or commit hash the maintainer cannot see. Reproducer source too, as fenced files, with the exact command to run it and a control case that must pass. After posting, open the posted page and check that the code blocks rendered intact. (c) Cover every variant known at send time (other spellings of the same input, other keywords, case-insensitive keys, other entry points), so a fix is not shipped for one spelling only. (d) Re-verify every claim on the current release and default branch on the day of sending and state that date; delete any claim we did not verify ourselves (platforms, versions, downstream effects). (e) End with one small question that makes the next step cheap for them: confirm receipt, and choose between a PR from us, a private fork, or them taking the patch. (f) After sending, wait; follow up only on silence, and make the follow-up self-contained (a recap plus all material again, never "see above"). (g) Our own drafts are checked against this list before they go to Andrei, so he reviews finished text, not a first version.

9. **Identifiers and links (decided 2026-12-06).** (a) `KFZ-<year>-<nnn>` is our internal key: assigned once, never reused, never renumbered, and not the key anyone else uses. Outside the registry the only shared key for a defect is the upstream's GHSA / CVE / GO-ID. It stays out of maintainer-facing text: the `disclosure-draft` subject has no KFZ id, and the id appears only as the final `Ref:` line. (b) The crash `signature` is algorithm **v1** (`fz_scrub.signature`: sha256 of class, subtype and the first three frames of the library, 12 hex kept). If the algorithm ever changes, add a `signature_v` field and leave existing signatures alone; never recompute them in place. A frameless failure falls back to the Fuzz function name, so the signature is a duplicate hint inside one project, not an identity. (c) Links are full `https://` URLs, never a bare `#N` or `repo#N` (a bare number is ambiguous across repositories). New records put them in `links`; `check` warns about bare refs in the free text of records first found on or after 2026-12-07. The 354 bare refs already in older records are left as they are.

## Lifecycle (derived from dates)
found -> reproduced -> reported -> acknowledged -> fixed. Public is a separate flag.

## Commands
```
python3 fz.py check              # validate records (run before every commit)
python3 fz.py list [--all]       # table; last column = verdict state (open unknown-flaky shown without --all)
python3 fz.py due [--days 30]    # deadlines, next actions and overdue verdict rechecks, overdue first
python3 fz.py verdicts-report    # read only: closed records that would need a verdict, and what they already say
python3 fz.py counters           # talk counters
python3 fz.py show KFZ-2026-004
python3 fz.py disclosure-draft KFZ-2026-004 [--days 30] [--format text|json]   # rule-7 draft; edit before sending
python3 fz.py new --module M --title T --class C   # new record, found = today; the id skips record files in OPEN PRs of the data repo (FZ_DATA_REPO, FZ_NO_OPEN_PRS=1 to disable)
python3 fz.py set KFZ-2026-004 dates.acknowledged='"2026-11-12"' next.date='"2026-11-20"'
python3 fz.py reported KFZ-2026-004 --channel "GitHub private advisory on owner/repo" --url https://... [--date YYYY-MM-DD]   # after YOU sent the report: dates.reported, channel, link, follow-up reminder; prints the disclosure deadline
python3 fz.py set KFZ-2026-004 cve='"CVE-2026-XXXXX"'
python3 fz.py render             # writes VIEW.md (generated, do not edit)
python3 fz.py intake [--crashers-root P] [--project X] [--module-dir D] [--attach ID] [--apply] [--no-notify] [--triage]
python3 fz.py intake --mark-false-positive crashers/<project>/<...> --reason TEXT [--apply] [VERDICT FLAGS]
python3 fz.py intake --mark-handled crashers/<project>/<...|glob> --ref TEXT --reason TEXT [--apply] [VERDICT FLAGS]
   VERDICT FLAGS: --verdict-method cold-input,load --verdict-commit HEX --verdict-inputs N
                  --verdict-runs cold-input=5,load=3 --verdict-pass N --verdict-fail N
                  --verdict-function FuzzX --verdict-class CLASS [--verdict-state S] [--verdict-date D]
                  [--verdict-recheck-by D]   or   --verdict-json FILE (flags override the file)
python3 fz.py intake --dast FILE [--exceptions FILE] [--format auto|nuclei|zap] [--report-path P] [--module M] [--apply]   # DAST report vs registry (dry run)
python3 fz.py dast-health --heartbeat PATH [--max-hours N] [--limit NAME=HOURS]   # read only: last exit=0 per scan and the gap
python3 fz.py progress (--id KFZ-... | --all) [--max-age-days N] [--show-control-output] [--apply] [--no-notify]
python3 fz.py canaries [--inputs-root CHECKOUT]   # wave-1 known-finding gates; exit 0 required
python3 fz.py intake --wave1 [--private-root P]   # classify private wave-1 crashers (report only)
python3 fz.py coverage [--harness-dir D] [--max-drop PTS] [--apply]   # per-target coverage -> COVERAGE.md (replay only, ~1 min)
python3 fz.py sync-prs [--id ID] [--apply] [--gh CMD | --from-json FILE]   # fix_prs[].state from GitHub (read-only query)
python3 fz.py shapes [--since 24h] [--private-root P]   # new signatures per wave-1 target (advisory)
python3 fz.py waiver-checklist <module> <Func> <signature>   # the five artifacts a wave-1 waiver needs
python3 fz.py found-by-proposal [--targets-conf FILE ...] [--out FILE] [--all]   # read only: proposed found_by per record, as a TSV (see "found_by")
python3 -m unittest discover -s tests -t tests    # run from registry/
```
Values for `set` are parsed as JSON, so strings need inner quotes. An empty value clears a field.

`intake` finds first-party harnesses (keyorix, dashdiag crashers) in `~/proj/<project>`; override with `FZ_FIRST_PARTY_DIRS="keyorix=/path,dashdiag=/path"` or `--module-dir`.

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

`--triage` (flag-gated, **default off**; requires `ANTHROPIC_API_KEY` env var) runs the AI-T1 first-pass triage on each new record immediately after it is created: Stage 1 gathers deterministic evidence (crash class, stack frames, module, surface heuristics) from the already-scrubbed replay output; Stage 2 calls the Anthropic Messages API and produces a `triage_note` dict attached to the record (fields: `root_cause_class`, `attacker_control`, `trust_boundary`, `privilege_required`, `note`, `evidence_basis`; plus `generated_by` and `policy` markers). The note is written to the record file only when `--apply` is also given, and is always marked "human review required before any action." Omitting `--triage` leaves intake behaviour 100% unchanged. If `ANTHROPIC_API_KEY` is not set the triage step is silently skipped and the record is still created normally. Use `FZ_TRIAGE_MODEL` to override the model (default: `claude-haiku-4-5-20251001`).

**keyorix-audit-tooling/entrypoints.json integration: not yet built (TODO).** The backlog item AI-T1 specifies that the trust-boundary and authz-mechanism fields should eventually be populated from `keyorix-audit-tooling/entrypoints.json` (which records `auth_state`/`middleware_chain`/`authz_mechanism` for each entry point). That tooling repo and file do not exist yet. Until they do, the `trust_boundary` field in `triage_note` is populated from a heuristic (function-name and frame keywords) rather than traced deterministic evidence. This is called out in a comment in `fz_ai_triage.py`.

`--mark-handled CRASHER_DIR_OR_GLOB --ref TEXT --reason TEXT [--apply]` (dry-run by default) records crasher dirs that were fixed or triaged elsewhere (ledger row, PR) without replaying them. It creates one `handled-elsewhere` record per (project, Fuzz function) group and adds the dirs to `index/crashers.json`, so later intake runs count them as `handled` instead of `unmapped`. The argument is a repo-relative dir or an `fnmatch` glob (an entry matches if it or any ancestor dir does); already-known dirs are skipped. With `--attach ID` (and no `--ref`) the dirs are linked to that existing record instead, with a note carrying your `--reason` (state there whether it was replayed). The tool itself never replays in this mode. Only paths, the ref and the reason are stored, never input bytes.

### sync-prs
Refreshes `fix_prs[].state` with a read-only `pr view N -R owner/repo --json number,state,mergedAt,url` per PR (each PR queried once). Dry-run by default; `--apply` writes `fix_prs[].state` and nothing else. When a PR is `MERGED` and the record has no `dates.fixed`, it prints a suggested `fz.py set ID dates.fixed=...` with the merge date: a merged PR is not proof the defect is gone, so the date is set by hand after checking. Exit 1 on any query error. The CLI is `--gh`, else `$FZ_GH`, else `kgh` if on PATH, else `gh`. In a sandboxed session kgh cannot run from a subprocess: run the `kgh pr view ...` calls by hand, save the objects as a JSON list and pass `--from-json FILE`.

### Wave-1 triage (fz_wave1.py, report only)
Nothing in this section writes the registry or uses the network. Every line of subprocess output goes through `fz_scrub` and only names, classes and signatures are printed.

`canaries [--inputs-root CHECKOUT]`: runs every `Test*Canary*` / `Test*Narrow*` test (plus `TestLoopCheckFlagsKnownLoops`) in `harnesses/upstream-wave1/**` and `harnesses/dashdiag-libs` with `go test -v`. `WAVE1_KNOWN_FINDINGS_DIR` is set to `<inputs-root>/crashers/upstream-wave1/<lib-version>`, where `<lib-version>` is the default path in the harness's own loader. A package with one lib gets that dir for all its tests. A package with several (groupd: terminfo and gotenv) is split per test: each input-reading test takes the one lib named by the loader helper it calls (followed through the package's helper calls), and one that names none or several is a FAIL. The default root is this checkout, where the inputs are committed. Prints one line per test (module, name, `input` or `inline`, PASS/SKIP/FAIL). `inline` tests never read a file. Exits 1 on any SKIP, FAIL or missing input dir.

`intake --wave1 [--private-root P]` (default `~/proj/fuzz-upstream-wave1/private`, the raw run layout `crashers/<module>/<Func>/<ts>/`, not the `--inputs-root` tree): runs `harnesses/upstream-wave1/check-pins.sh` first and refuses (exit 2) on a mismatch. Each crasher is mapped to `harnesses/upstream-wave1/<module>` or `harnesses/<module>` and replayed with the same replay/classify/signature path as `intake` (3 runs, `GOPROXY=off`). A crasher dir holding several Go corpus files (first line `go test fuzz v1`) has every file replayed and listed on its own; other files in the dir are ignored. (Plain `intake` still replays only the first file and prints a note when a dir has more.) One line per signature, then the crashers:
- `new`: fails 3/3 and the signature is in no record (`index/signatures.json` or a record's `signature`).
- `known-record`: fails 3/3 and the signature belongs to a record (its id is printed).
- `known-waived`: clean with the waivers, fails with `WAVE1_NO_WAIVERS=1` (the switch every waiver call site in the wave-1 harnesses honours; parked oracles stay parked). The signature is taken from the waivers-off failure.
- `pre-minimization-artifact`: the first replay is clean AND the run log (`runs/*/<module>.<Func>.<ts>.log`) says the worker was killed during minimization. The saved input is the pre-minimization one, so the real input must be rebuilt by hand.
- `flaky`: 1-2 of 3 replays fail.
- `no-repro`: clean with and without waivers (fixed, behind a parked oracle such as `WAVE1_CELLBUF_ESCAPES`, or not reproducible).
- `unmapped`: no input file, no harness, or a harness/build error.
`--apply` is rejected: nothing is written.

`shapes [--since 24h] [--private-root P]` (advisory): classifies the crashers whose `<ts>` dir (UTC) falls in the window exactly as `intake --wave1` does, then prints per (module, Func) the number of distinct `new` signatures (split by class, which includes the subtype, e.g. `panic-index-slice-out-of-range`) and the counts of the other verdicts. `PARK-CANDIDATE` is printed when one target has 3 or more new signatures of one class in the window: a hint to park that oracle (as cellbuf ESCAPES and WIDTH were) instead of adding waivers. It never parks anything itself. `--since` takes N then `m`, `h` or `d`.

`waiver-checklist <module> <Func> <signature>`: prints a checklist of the five artifacts every waiver needs, with real file and test names from the harness: (1) the narrow predicate in the file that declares `<Func>`, called as `!waiversOff() && <shape>(...)`; (2) a `Test<Shape>Narrow` narrowness test; (3) a `TestKnownFinding<Lib><N>Canary` reading the saved input from `crashers/upstream-wave1/<lib-version>/<Func>/<ts>/` (the lib dir is the one that already holds inputs for `<Func>`); (4) the registry record (`fz.py set` on the record that owns the signature, or `fz.py new` + `set`); (5) the progression test in `crashers/upstream-wave1/<lib-version>/progress/`, plus the `fz.py set ... progression=` command. Placeholders mark every human decision. It generates no Go code (how narrow a waiver is stays a human judgment), writes nothing and prints no bytes.

### progress
For each active record with a `progression` block:
- `go-test`: resolve `@latest`, download the latest and the affected version, copy each tree to a temp dir, add `test_file` (into `progression.package`, default the module root), run `test_name`. The CONTROL run on the affected version goes first; if it does not reproduce, the result is `inconclusive: control failed` and nothing else is concluded.
  - `progression.expect` (go-test only, default `"fail"`): `"fail"` means the defect is present when the test fails. `"match"` means it is present when the SCRUBBED test output contains at least one pattern from `progression.match` (regexes, tried against the scrubbed `go test -v` output), whether the test passes or fails; no marker = `not reproduced`. Patterns must be class-level (panic class such as `runtime error: index out of range`, function names); `check` rejects quotes, hex tokens and byte escapes. Remember the scrub drops log lines that contain quotes or short hex tokens, so a marker has to sit on a line that survives. Build errors are always `error`.
  - In match mode `progression.last.note` and `--show-control-output` name the matched pattern(s) (class-level strings only, never log text).
  - When the latest checked version IS the affected version, `progress` and VIEW.md show `no newer release (present at affected)` instead of `still present`. The stored `latest_result` stays `still present` (counters and older readers are unaffected; the control must have reproduced for it to be set), and `still present` is shown only when a newer version was actually checked. A regression ALERT needs a version different from the control version.
  - `progression.track` (go-test only): `"release"` (default) compares against `@latest`; `"default-branch"` compares against the newest pseudo-version of `main` (then `master`, or `progression.branch`), for modules whose newest release equals the affected version.
  - `--show-control-output` prints scrubbed test names and PASS/FAIL for the control and latest runs (never test log text), to help decide `expect`.
- `script`: run the script; exit 0 = not reproduced, 2 = reproduced, other = error.
- Only `progression.last` is written. `dates.fixed` is never set automatically: on `not reproduced` a suggestion is printed. A record that already has `dates.fixed` and reproduces at a newer version prints an ALERT (exit status 2, ntfy if configured).
- `due` flags a progression never checked or last checked more than 14 days ago; `render` shows latest version, result and checked date.

## Verdict (closures that say "not reproducible")
Optional block `verdict` on `false-positive` and `handled-elsewhere` records (an error on any other disposition). All fields are required except `recheck_by`; names and counts only, never input bytes (rule 2):
```
"verdict": {"state": "unknown-flaky" | "not-reproducible",
            "method": ["cold-input", "warm-function", "load", "starved"],   # what was done; distinct, non-empty
            "commit": "27ab27ebf",                    # the tree replayed, 7-40 lowercase hex
            "date": "2026-12-10",                     # when it was checked, not in the future
            "inputs": 2,                              # stored inputs replayed (>= 1 with cold-input)
            "runs": {"cold-input": 3, "load": 2},     # runs per input and method; keys = method
            "result": {"pass": 6, "fail": 0},         # for cold-input/warm-function only: pass+fail = inputs x runs
            "function": "FuzzX", "class": "unknown-flaky",   # what the verdict speaks about
            "recheck_by": "2027-01-09"}               # optional
```
- `cold-input`: a fresh process per stored input. `warm-function`: the whole fuzz function replayed in one warm process (the old "plain replay"). `load`: run under CPU/IO load or parallel. `starved`: with a small memory, time or descriptor budget.
- `state: unknown-flaky` expires 30 days after `date`, `not-reproducible` after 90, unless `recheck_by` says otherwise. `check` warns when it is overdue (and when a `not-reproducible` verdict never ran cold-input plus load or starved); `due` lists it with the action "replay cold and under load"; `list` shows the state.
- **Who needs one.** `check` makes the verdict an error for a `false-positive` or `handled-elsewhere` record whose notes or class say not reproducible, unknown-flaky, transient or flaky (or rest on "N/N PASS" or on a match that was not replayed), **if the record was closed on or after 2026-12-10**. The date is `dates.closed`, else `dates.found`. `intake --mark-false-positive` and `--mark-handled` set `dates.closed` to today and refuse (exit 2, nothing written) a record that would need a verdict and has none or an invalid one. Edit a legacy record by hand into a not-reproducible closure: set `dates.closed` too, or `check` cannot see the change.
- **Legacy.** Older records stay valid; `check` prints how many it counts as "legacy" (no verdict). `verdicts-report` lists them with what the notes already say (function, class, guessed method, commit candidates, check date; "unknown" when the record does not say) and changes nothing. A verdict is added when the record is next replayed, with `fz.py set ID verdict='{...}'`.

## Defects vs vulnerabilities (two separate counters)
`security: false` on an `active` record marks a DEFECT: a reproducible bug with no security impact, found as a by-product of fuzzing. Records without the flag (or `security: true`) are vulnerabilities. `counters` and `render` print two blocks that are never mixed:
- Vulnerabilities: found / reproduced / reported / acknowledged / fixed / public (meaning unchanged).
- Defects: found / reported / fixed, split by `scope` (`upstream` third-party vs `first-party`).

A defect counts as found only when `dates.reproduced` is set and, for `upstream` records, `progression.last.latest_result` is `still present` on the newest release (or `dates.fixed` is set: it was present, and has since been fixed). Upstream defects without a progression result (or with an inconclusive control) are listed as `unverified` and excluded; ones that no longer reproduce at the latest release are listed as `not present` and excluded. `check` requires a note on every `security: false` record (`security_note` or `notes`) saying why there is no security impact. `deadline()` is none for defects (no embargo clock); `due` flags only progression age, explicit `next` actions and defects unreported for more than 14 days. One root cause = one record (signature dedup).

Usage: `fz.py new ...` then `fz.py set ID security=false security_note='"<why no security impact>"'`. Nothing is reported anywhere by the tool.

## Workflow: crasher appears -> intake -> triage -> report
1. The rig rotates and pushes crashers to `crashers/`.
2. `fz.py intake` (dry-run, then `--apply`). Look at `unmapped` and `-flaky` lines.
3. Triage the new record: set `severity`, `scope`, `reachability`; mark noise with `--mark-false-positive`.
4. Report (manual, never automatic): set `dates.reported`, `channel`, `advisory`, `next`.
5. `fz.py progress --apply` runs weekly (see RUNBOOK-scheduling.md) and tells you when upstream appears fixed or regresses.

## Record fields
id, title, module, versions, scope (upstream|first-party), class, severity, disposition, dates{found,reproduced,reported,acknowledged,fixed; optional closed}, channel, advisory[{id,visibility,url}], cve, go_id, public_proof[], credit{status,note}, reachability{keyorix,dashdiag,note}, guard, repro{private_path,regression_test}, deadline_override, next{date,text}, notes.

Optional (disclosure draft — populate before sending the first private-channel message):
- `cwe`: CWE identifier and name (e.g. `"CWE-400: Uncontrolled Resource Consumption"`). Used by `disclosure-draft` to fill the CWE section; falls back to `class` if absent.
- `fix_direction`: brief sketch of the suggested fix (a direction, not a patch). Populate before or after first contact.
- `duplicate_check`: one-line result of the upstream-search we ran (e.g. "searched upstream GitHub issues for X 2026-11-01, no existing report found"). All three fields are strings; `check` validates the type but does not require them.

Optional (intake / progress):
- `signature`: 12-hex crash signature. `crashers`: repo-relative crasher dirs linked to the record.
- `progression`: `{kind: "go-test"|"script", module, affected_version, test_file, test_name, package?, script, last{checked_at, latest_version, control_version, control_result, latest_result, note}}`. `last` is written by `progress`; the rest is configured by hand with `fz.py set`.
- `source`: how the defect was found: `fuzz` | `differential` (two implementations or backends compared) | `dast` (a running server driven over its API) | `review` | `external` (reported to us). Absent on older records, which is fine.
- `links`: `[{type, url, note?}]`, typed links to anything outside the record (PR, issue, advisory, commit, report, other). `type` is `pr` | `issue` | `advisory` | `commit` | `report` | `other`; `url` must be a full `https://` URL. Additive: records without it stay valid.
- `exemptions`: `[{repo, path, symbol?, note?}]`, places in OUR code (a harness budget skip, a waiver) that exist only because of this defect. `repo` is `owner/name`, `path` is repo-relative. The code should carry the record id in a comment so a ratchet test in that repo can find untagged ones. When `fz.py progress` sees the defect stop reproducing on a release (and `dates.fixed` is unset) it appends `remove the exemptions tagged KFZ-...: <repo> <path>:<symbol>` to the notification. Added 2026-12-07 (azcore KFZ-2026-055: `KnownAzcoreNestedErrorBody`).
- Pre-releases: `@latest` never returns a pre-release while a stable release exists, so a fix that ships first as `v1.24.1-beta.1` is invisible to the release track. For a record with a MERGED `fix_prs` entry or with `exemptions`, `progress` also runs the reproducer on the newest pre-release above the latest release and stores `progression.last.prerelease {version, result}`. A pre-release that no longer reproduces while the release still does sends one notification per pre-release version (it does not set `dates.fixed`).
- `fix_prs`: `[{repo, number, state, url, note?}]`, the PRs that fix the defect. `repo` is `owner/name`, `state` is the GitHub state `OPEN` | `MERGED` | `CLOSED` (a draft is `OPEN`), `url` must be `https://github.com/<repo>/pull/<number>`, `note` is optional free text (e.g. "query half only"). `check` validates the shape and warns when a fix PR is `MERGED` on an active record without `dates.fixed`; it never sets the date.
- `found_by`: which target, harness and oracle found the defect, so target budgets can be set from data (see "found_by" below). An object; every key optional.
- `repro.private_path` may also point at first-party evidence kept outside this repo under `~/proj/<name>-private/` (never a public tree). As everywhere: a path, never the bytes.
- Index files (tool-maintained, committed): `index/crashers.json` (crasher dir -> record id), `index/signatures.json` (signature -> record id).

## found_by
Optional object on a record: which target found the defect, and through which oracle. It answers "which targets pay for their CPU time", which `source` (a single word) cannot.

| key | value |
|---|---|
| `target_id` | the `<pkg-slug>__<FuzzFunc>` id used by `scripts/fuzzing/targets.d/` (package path with `/` as `-`, two underscores, the function), or a free id for a non-Go tool |
| `harness` | path or id of the harness that drove the target |
| `oracle` | the check that fired: `panic`, `differential`, `round-trip`, `sequence`, ... (free text) |
| `tool` | `native-fuzz` \| `crbx-fz vdiff` \| `learner` \| `review` \| `dast` \| `sast` \| `manual` |
| `campaign` | campaign id or date |
| `commit_under_test` | the commit the target ran against |

Every value is a non-empty string. A value nobody knows is written `"unknown"`, never guessed (an `"unknown"` is an answer; a missing key says nobody looked). `check` rejects a `found_by` that is not an object, a key outside the table, a non-string or empty value, and a `tool` outside the list (other than `"unknown"`). It also prints ONE warning counting the active records without `found_by`; that is a count, never an error, so nothing breaks while records are backfilled.

Target and oracle are separate on purpose: `oracle-gap` is the largest class, and there the oracle or harness that was missing is what changed, not the target.

### found-by-proposal (read only)
`python3 fz.py found-by-proposal --targets-conf <keyorix>/scripts/fuzzing/targets.conf [--targets-conf <more>] --out docs/found-by-proposal-<date>.tsv` reads the records and writes a TSV: `record_id`, `proposed_target_id`, `proposed_tool`, `evidence`, `confidence`. It never edits a record, never reads crash bytes (only paths and text the records already hold), and the TSV is applied by a human through a data PR, not by the tool. Without `--targets-conf` it reads `bump-check/*/targets.conf` of the data repo and `$FZ_PROJ/keyorix/scripts/fuzzing/targets.conf`. A summary goes to stderr.

- `high`: `repro.private_path` or the title names a `Fuzz...` function. `low`: only a referenced `crashers[]` directory names it (or, when none does, `repro.regression_test` or `notes`). `none`: nothing names one; the target is `unknown`.
- The target id comes from a `targets.conf` row when exactly one matches the function (using the crasher directory as a package hint). When the function is in no readable `targets.conf` the id is `<record module with / as ->__<Func>`, and the evidence column says so. When the function is in several packages and the record names none, the id is `unknown__<Func>`.
- The tool is `dast` or `review` from `source`, `crbx-fz vdiff`/`learner`/`sast` only when the title or notes say so (quoted in the evidence), `native-fuzz` when a path, title or crasher directory names a Go `Fuzz...` function, otherwise `unknown`.
- Cannot know: which of several credited parties found it when a target and the oracle that fired both changed in one campaign (the TSV credits the target the record names, never the oracle); the oracle, harness, campaign and commit (no record field carries them, so they are not proposed); and anything for a record whose text never names a function.

## When something happens
- Filed a report: `python3 fz.py reported ID --channel ... --url ...` (sets `dates.reported`, `channel`, a link and `next`; the 90-day clock starts for vulnerability records, defects have none). Add `advisory` by hand when the advisory has an id.
- Maintainer replied: set `dates.acknowledged`.
- Upstream fixed it: set `dates.fixed`; run the repro against the fixed version; make sure a regression test exists.
- Published advisory / vulndb / CVE: add to `public_proof`, set `cve` / `go_id`.
- Then `python3 fz.py check && python3 fz.py render`.

## Filing engine findings (`intake --finding`)

`crbx-fz quick --findings DIR` writes one `crbx-fz.finding/v1` JSON file per root cause (see engine/README.md).
`python3 fz.py intake --finding DIR --scope upstream|first-party [--apply]` files them (dry run without `--apply`):
each file is re-validated (schema, severity `unrated`, no stored crash input, evidence only for Go runtime
errors), a record with the same engine signature is reported as `known` and not written again, otherwise the
next `KFZ-` id is allocated with disposition `active`. The engine's own verdict is kept under `crbxfz`; the
`triage` key stays free for the AI-T1 step, and `repro.private_path` is `TODO` until a person attaches the
reproducer. A hint lists existing records of the same module.

## DAST intake (`intake --dast`, `dast-health`; fz_dast.py)
Brings a nuclei SARIF 2.1.0 file or a ZAP traditional JSON report into the registry, so a DAST alert and a fuzz finding share the signature index, the severity vocabulary and the disclosure clock. Standard library only, no network. It runs next to `create-issues.sh` on CT 221 and does not replace it or touch the GitHub issues flow.

`intake --dast FILE [--exceptions FILE] [--format auto|nuclei|zap] [--report-path P] [--module M] [--apply]`: dry run unless `--apply`. One row per distinct (tool, rule id, method, normalised path): the URL is cut to its path (no host, query or fragment), UUID, number and long-hex segments become `{uuid}`, `{n}`, `{hex}`, and a segment with characters outside `[A-Za-z0-9._~:@+=,-]` or over 64 characters becomes `{x}` (so a payload in a path is not stored). Per row:
- `accepted`: matched by the exceptions list; dropped, nothing filed. `--exceptions` takes a JSON export (list or `{"x": [...]}` of ids or objects) or the small YAML subset (a list, optionally under a top-level `key:`, of scalars or one-level mappings with `id`/`rule`/`template`/`plugin` plus optional `path` glob and `method`; comments and quotes are handled). Nested lists, flow style, multi-line values and an entry with no id key are an error (exit 2): use a JSON export then.
- `known-record <KFZ id>`: the signature (`sha256("dast1|tool|rule|method|path")[:12]`, field `signature`, also in `index/signatures.json`) is already a record; the disposition is printed, nothing is written.
- `new`: with `--apply` a record is created with `source: dast`, `scope: first-party`, `disposition: active`, severity from the rule (below), `cwe` when the rule names one, `repro.private_path` = the stored raw report (`--report-path`, default the FILE path as given; `--apply` refuses a path `check` would reject, so pass `~/proj/<name>-private/...`), `repro.report_sha256` of the file, a `dast` block (tool, rule, method, normalised path, instance count) and a triage reminder in `next`. Re-running with `--apply` is idempotent.
- `possible-duplicate <KFZ id>` is printed under a `new` row when a non-DAST record names the same normalised route (fields `endpoint`, `route`, `handler`, `entrypoint`, an optional leading method ignored, `{id}`/`:id` equal to any parameter segment) and the same weakness class (a shared CWE number, or `class` equal to the rule id or `cwe-N`). Nothing is merged or edited.
- `run-failed` (exit 3, nothing compared or written): SARIF is only `clean` when every run has `invocations[].executionSuccessful == true` and there are no results. Zero results from a run that says `false`, says nothing, has no invocation or no runs is `run-failed`, never `clean` (the 2026-09 scan that scanned nothing). Results from a run that is not proven successful are filed with a `warning` line (partial). A ZAP report with no `site` is `run-failed`; a site with no alerts is `clean` (ZAP has no execution flag).

Severity is the rule's own, never ours: a vocabulary `severity` property, else `security-severity` (>=9 critical, >=7 high, >=4 medium, >0 low), else the SARIF `level` (error high, warning medium, note low, none informational; coarse: nuclei critical also arrives as error), else `unrated`. ZAP `riskcode` 3/2/1/0 is high/medium/low/informational. Fixing a wrong rule severity is a normal `fz.py set`.

**Never read, stored or printed:** response bodies, ZAP `evidence`/`attack`/`param`/`otherinfo`, SARIF `message.text` and code flows, request/response text, payloads, query strings, host names. Only rule id, a sanitised rule name (80 characters, no quotes), method, the normalised path, CWE numbers, severity, an instance count and the report path and sha256 reach a record or the output (registry rule 2; `tests/test_dast.py` plants a canary string in every field and greps records, index and output). Exit codes: 0 done (also `clean`), 2 unreadable input, unsupported exceptions file or refused path, 3 `run-failed`.

`dast-health --heartbeat PATH [--max-hours N] [--limit NAME=HOURS]` (read only): parses `heartbeat.log` lines `<ts> scan=<name> start=<ts> end=<ts> exit=<n> sha=<s>` (ISO, `date` or epoch timestamps; malformed lines are counted and listed, never fatal) and prints per scan name the last `exit=0` run (its `end`), the gap to now in hours, runs, failed runs since, the last exit code and the sha. `ALERT` and exit 1 when the gap exceeds the limit (default 96 h, which covers Friday to Monday; give weekly scans their own, e.g. `--limit spider=200`), when a scan has never succeeded, or when no valid line exists. This is the DAST-ALERT logic on the registry side, so a stopped scan shows up in a command that is run, not only as a line in `cron.log`.

Does not do: connect to the DAST host, CT 221 or pve01; change `create-issues.sh`, `accepted-exceptions.yaml` or any GitHub issue; merge a DAST record with a fuzz record; correlate nuclei and ZAP rows of the same bug (their rule ids differ, so they stay two records); match a handler name that is not a route.

## attach-siblings
`python3 fz.py attach-siblings [--crashers-root DIR] [--apply]` (dry-run by default). Every crasher input gets a row. An input belongs
to its fuzz function for certain and to a defect (a record) only after a replay gives the same signature, so records are never
changed by this command. An input that is in no record and not in `index/crashers.json` gets a row in `index/inputs.json`
(function, sha256, size, date added, status): `candidate` with the record(s) that cover a sibling input of the same function, or
`unattributed` when the function has no record. An input a record already names (its `crashers`, or a `private_path` that is a
whole fuzz-function dir) is only added to `crashers.json`. Refs shallower than `crashers/<project>/<pkg>/<Fuzz>` (an umbrella
record naming a whole project) cover nothing. `upstream-wave1` and `seed_*` are skipped. Only paths and hashes are stored, never
input bytes. Replaying candidates on newer versions (the progression pass) is what turns a row into `confirmed` or a new record.

## replay-inputs
`python3 fz.py replay-inputs --list` prints the open rows (status candidate / unattributed, project keyorix or dashdiag) of
`index/inputs.json`; `--results FILE [--main SHA] [--apply]` takes the runner's `crasher-replay.sh` lines and records the last 4 verdicts
on each row. It never edits a record and never confirms a row (confirming needs the same signature). Events: `ALERT` (an input of a
candidate record that is fixed, false-positive or handled-elsewhere FAILS on main, exit 2), `NEW` (fails, no candidate record),
`OPEN` (fails, candidate record still open), `FLAKY`. `ops/fz-inputs-orch.sh` runs it from fz-orch with the replays on fz-runner and
opens a PR that changes only `index/inputs.json`.
