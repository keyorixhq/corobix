# Wave-1 upstream fuzzing: runbook

Scope: 18 fuzz targets in 11 modules (10 under this directory plus the cellbuf
target in `../dashdiag-libs`), against third-party libraries at the versions
Keyorix and DashDiag pin. Entry point: `./run-wave.sh`.

## Run it

    ./run-wave.sh --dry-run                 # prints the sizing and the plan
    ./run-wave.sh --fuzztime 5m             # smoke: every target once
    ./run-wave.sh --fuzztime 2h --rounds 3  # campaign

Needs Go 1.27.3 (`GOTOOLCHAIN=local` is the default). `check-pins.sh` runs first
and aborts if a harness builds different dependency versions than the consumer
binary; `--no-pins` skips it (do not, except to debug the check itself).

## Sizing

The script reads the core count and free memory, prints what it chose, and runs
`jobs` targets at once with `parallel` workers each:

- `reserve` = 2 cores when the machine has 8 or more, else 1
- `parallel` = 2 (what the wave-1 sanity runs used)
- `jobs` = (cores - reserve) / parallel, capped by free memory / 1500 MB

Every number is an override flag. The 1500 MB figure is a guess; no wave-1 target
has had its peak memory measured. The Mac smoke run of 2026-11-04 is the only
data (see "Measured" below). **Nothing has been measured on PVE.**

## Where failing inputs go

A failing input is an undisclosed third-party reproducer. The script moves it to
`<private>/crashers/<module>/<Func>/<UTC time>/` and writes all logs to
`<private>/runs/<run id>/`. It prints counts and result words only, never log
lines. `<private>` defaults to `~/proj/fuzz-upstream-wave1/private` and the
script refuses a path inside the fuzz-corpus checkout. Triage with
`registry/fz.py intake --wave1`. Saved inputs that waivers and canaries depend on
live under `crashers/upstream-wave1/<lib>/` and are committed to this private repo
(PR #60), because canaries need them in every checkout. Never push that tree to a
public repo or fork, and never attach it to a message, issue or artifact.

Result words: `PASS`; `CRASHER(n)`; `ERROR(...)` means the run failed with no
input to show (build or harness problem): read that log before trusting any
`PASS` from the same run.

## Known-finding gates (read before believing a PASS)

Each waiver has a canary that fails when the bug stops reproducing. **Canaries
that read a saved input skip when it is absent, which leaves their waiver
unguarded.** They look in `crashers/upstream-wave1/<lib-version>/` of the
fuzz-corpus checkout (relative to the harness), or in `WAVE1_KNOWN_FINDINGS_DIR`
(that one `<lib-version>` directory, not a root). The inputs are committed
(PR #60), so any checkout works as long as it is at a commit that includes that
tree.

Run `python3 registry/fz.py canaries` and require exit 0. It runs every
`Test*Canary*` and `Test*Narrow*` test (plus `TestLoopCheckFlagsKnownLoops`) in
the wave-1 harnesses with `WAVE1_KNOWN_FINDINGS_DIR` set per package from
`--inputs-root` (default: the checkout), prints one line per test (`input` or
`inline`, then PASS/SKIP/FAIL), and exits non-zero on any SKIP, FAIL or missing
input directory. `inline` tests never read a file, so they pass on any root.

Parked oracles, off by default: `WAVE1_CELLBUF_WIDTH=1` (cellbuf WIDTH),
`WAVE1_CELLBUF_ESCAPES=1` (cellbuf ESCAPES, parked 2026-11-04 after the sixth
shape of the x/ansi family in one day), `WAVE1_GOTENV_ROUNDTRIP=1` (gotenv round trip). Other `WAVE1_*` variables are
diagnostics and replay inputs; each harness README says which.

## Placement: PVE or cloud

Recommendation (yours to confirm):

- **PVE or the Mac for anything that can produce a crasher.** The reproducers are
  undisclosed; they should be created and stay on machines you control. A cloud
  container is ephemeral, and anything a crasher run leaves there has to be
  fetched back or lost.
- **Long campaigns on PVE**, on a VM with a fixed core count and nothing else
  timing-sensitive on it. Do not use `pve01` while the mutation speed study runs
  (the janitors stop 2026-11-10 00:00Z), and keep off hosts reserved by another
  session.
- **The cloud container only** for work that touches no crasher: reading
  reports, building tables, running `fz.py check`.
- **Not decided:** whether a 24 h campaign is worth a VM before the harness gaps
  below are closed.

## Known gaps (the PASS in a smoke run does not cover these)

- cellbuf: harness incomplete, unclassified WIDTH/CONTENT inputs remain, and the
  ESCAPES oracle is parked (several known shapes waived with canaries; the rest
  are unclassified in the private crashers path).
- pkcs8: about 129 of 1.34M executions reached the round-trip oracle; needs
  structure-aware seeds.
- go-redis: the pub/sub push exclusion is guarded by `TestKnownFindingGoRedis1Canary`
  (stub replay, no saved input), which goes red when the finding stops reproducing
  at the pinned version. There is deliberately no `WAVE1_NO_WAIVERS` switch for it:
  the generator never emits the pub/sub names, so a crasher it produces cannot be
  go-redis-1, and the saved input that found it predates the exclusion and replays
  clean today (so `intake --wave1` would call it no-repro either way).
- jsonschema-go: `$dynamicRef` and `not` edge cases untested.
- The wave-1 harness branches were merged to main in PR #61.

## Measured

See the table appended below after each smoke run.

### Mac smoke, 2026-11-04 (MacBook, 10 cores, 24 GB; about 6 GB free during the run)

Sizing chosen: reserve 2, parallel 2, jobs 3 (forced; the formula gave 4), fuzztime 5m, 18 targets, finished in about 30 min wall. Other sessions were using the machine. Executions are per target in 5 minutes with 2 workers, so they say nothing about PVE speed.

| Module | Target | Execs | Result |
|---|---|---|---|
| cbor | FuzzCBORWebAuthnModeAny | 1,851,560 | PASS |
| cbor | FuzzCBORWebAuthnTyped | 1,869,214 | PASS |
| dashdiag-libs | FuzzCellbufWrapProperties | 144,222 | CRASHER(1) |
| gomail | FuzzGoMailHostileSMTPServer | 224,451 | PASS |
| goxmldsig | FuzzXMLDSigGeneratedContentMutation | 236,085 | PASS |
| goxmldsig | FuzzXMLDSigSignedContentMutation | 2,445,220 | PASS |
| groupd | FuzzGotenv | 207,800 | PASS |
| groupd | FuzzTerminfoDecode | 203,812 | PASS |
| groupd | FuzzTerminfoPrintf | 462,096 | CRASHER(1) |
| jsonschema | FuzzGoogleJSONSchemaResolveValidate | 204,023 | CRASHER(1) |
| jsonschema | FuzzJSONSchemaDifferential | 843,411 | PASS |
| jsonschema | FuzzJSONSchemaV6CompileValidate | 1,178,268 | PASS |
| mongoscram | FuzzMongoSCRAMHostileServer | 621,464 | PASS |
| mongoscram | FuzzSASLprepIdempotent | 1,600,157 | PASS |
| pkcs8 | FuzzPKCS8 | 3,652,386 | PASS |
| redis | FuzzRedisRESP3TypedHelpers | 70,912 | PASS |
| uritemplate | FuzzURITemplate | 517,242 | CRASHER(1) |
| yaml | FuzzYAMLv3FamilyDifferential | 892,793 | PASS |

All four CRASHER rows were triaged on 2026-11-04 (registry KFZ-2026-021 note,
-028 note, -033 note, -035). Each now has a narrow waiver and a canary in the
harness, and a 4 minute rerun of the three non-cellbuf targets passed (terminfo
Printf 2.36M, jsonschema 526K, uritemplate 387K executions). The jsonschema row
was a worker killed during minimization: the engine saved a pre-minimization
input that replays clean; the real input is a root `$ref` of `//`, now caught by
the loop check. cellbuf kept producing new shapes of one family, so its ESCAPES
oracle is parked by default (see above).

## Pin versus latest at intake

`fz.py intake --wave1` classifies a crasher on the pinned version (what ships). Add
`--latest` (and `--head` for the default branch) to replay it also on the newest upstream
code: needs network, runs in a temp copy of the harness, waivers off, one run each.
Verdicts: `both` (report candidate), `pin-only` (fixed upstream: record `not-reportable`,
note "fixed in <version>", next action "bump pin"), `latest-only`, `no-repro`,
`latest-error` (latest does not build with the harness; inconclusive). Report only.

## Fuzzing the pin versus the latest upstream (`--target`)

`run-wave.sh --target pin|latest|head|both` (default `pin`).

- `pin` fuzzes what the consumers ship (committed `go.mod`, `check-pins.sh` enforced). A crash here means exposure.
- `latest` / `head` rebuild the harness in a throw-away copy with the module(s) under test moved to the latest tag or the default-branch tip (`primary_mods` in `run-wave.sh` lists them per harness; other dependencies stay at their pinned versions unless Go needs to raise them). Committed `go.mod`/`go.sum` are never touched and `check-pins.sh` is skipped. A crash here that does not reproduce on the pin is a candidate new report.
- `both` runs `pin` and `latest`; without `--fuzztime` the default is split in half per run, with `--fuzztime` each run gets the full time.
- Output of a non-pin target goes to `<private>/targets/<target>/` (same `crashers/` and `runs/` layout, plus `versions.tsv` with the exact `module@version` of each run). Triage with `fz.py intake --wave1 --private-root <private>/targets/<target>`; intake replays against the pinned harness.
- `--dry-run` prints the resolved versions without fuzzing. Resolution needs network access to the Go module proxy.
- Limit: sibling harnesses import several libraries but only the primary one(s) move; `latest` for a pseudo-versioned module is the newest default-branch pseudo-version.

## Pin drift and bumps

`./pin-drift.py [--out FILE]` lists, for every library a harness requires directly,
the pinned version, which consumers (Keyorix, DashDiag) list that exact version in
`pins/*.tsv`, the latest release, how many commits the default branch is ahead of the
pin, the registry records for the module, and a status. It only reads (go proxy,
`gh api` GET, local files); rows it cannot resolve show `?`.

- `bump candidate`: a newer release exists. Turn it into a bump:
  1. In the consumer repo (Keyorix or DashDiag) bump the module on a branch, run its
     tests, and open the PR there. The consumer decides; the harness follows.
  2. After it merges, regenerate the consumer's reference list
     (`go list -m -f '{{.Path}}\t{{.Version}}...' all`, as the existing `pins/*.tsv`)
     as a new `pins/<consumer>-<short sha>.tsv`.
  3. In every harness whose `PINS` names that tsv, point `PINS` at the new file and run
     `./check-pins.sh --fix` (the re-check decides). A harness listing both consumers
     needs both tsvs current, or `check-pins.sh` fails.
     `check-pins.sh` also runs `go vet ./...` in each harness (`--no-vet` to skip): `go get` does
     not add `go.sum` entries for a newly pulled module, so a matching pin can still not build;
     if it reports `VET FAIL`, run `go get <module>/<pkg>@<version>` for the named package (not `go mod tidy`).
  4. Run the harness' `known_test.go` canaries: a canary that goes red means the bug
     is fixed in the new version. Remove that waiver and update the registry record
     (`dates.fixed`, disposition) in the same PR.
  5. Drop the superseded tsv once no `PINS` file names it.
- `fix pending release`: a registry record says the fix is on the default branch and
  there is no newer release. Do not bump to a commit; re-check on the date in the
  record's `next`.
- `no consumer`: neither Keyorix nor DashDiag lists the module (it left their module graph), so
  there is no consumer PR; bump the harness by hand and say so in the PR. `tooling`: only a
  `NOPINS` tool module requires it; not a library under test, ignore.
- Fuzz the pin for exposure and the latest release or default branch for new bugs; a
  crash only on the pin is "bump the pin", a crash on both is a new report.

## Version-differential replay and fuzz-the-diff (`vdiff/vdiff.py`)

Plan and the recorded first result: `VDIFF-PLAN.md`. Offline tests:
`python3 -m unittest vdiff/test_vdiff.py` (from this directory).

    vdiff/vdiff.py --only jsonschema,yaml [--against latest|head] corpus --grow 150
    vdiff/vdiff.py --against head replay     # pin vs latest/head on the same corpus
    vdiff/vdiff.py --against head funcs      # functions that differ between the versions
    vdiff/vdiff.py --against head focus      # which of them the corpus reaches + focus seeds

- Corpus = fuzz cache of the pinned build (`corpus --grow N` fuzzes N s per function first), saved crashers
  (`--extra` takes more private trees) and the hand-written seeds in `vdiff/seeds/<harness>/<Func>/`
  (put an input there when `focus` shows an unreached changed function and you can write one that reaches it).
- Classes: `fixed-in-latest`, `regression-in-latest`, `behaviour-change`; a difference that does not repeat
  on a second replay is `unstable`. Differing inputs go to `<private>/vdiff/<harness>/diffs/<class>/`
  (private; stdout shows counts and result words only).
- Controls: `--against ver:<module>=<version>` forces a version, `--against patch:<module>=<dir>` builds against a
  modified copy (planted defect). Run one before believing a "no differences" result.
- Harnesses covered: yaml, jsonschema, uritemplate, pkcs8 (probe in `vdiff/probes/<harness>/`; to add one, write
  `vdProbe(fn, args) (word, output)` next to the others and list its fuzz functions in `FUNCS`).
- `run-wave.sh` can be sourced for `primary_mods` / `resolve_version` with `RUN_WAVE_SOURCE_ONLY=1`.

## Cost oracles (opt-in)

`harnesses/fuzzguard/cost` adds deterministic growth, network and disk checks
(scope, method limits and the pre-registered success rule are in
`COST-ORACLES.md`). Targets, not in `run-wave.sh` by default:

| Target | Oracle |
|---|---|
| `uritemplate:FuzzURITemplateCost` | Match cost per doubling (template and URI repeated k times) |
| `yaml:FuzzYAMLCost` | decode cost, document nested k times, four decoders |
| `jsonschema:FuzzJSONSchemaCost` | compile+validate cost, schema in `allOf` x k and instance in an array x k (schemas with references are skipped) |
| `jsonschema:FuzzJSONSchemaNoNetwork` | default configuration must not make an HTTP request |
| `kinopenapi-sibling:FuzzKinVisitCost` | VisitJSON cost, instance array x k, legacy and 2020 validators |
| `mongoscram:FuzzMongoSCRAMNetCost` | client bytes written versus read, any HTTP |
| `gomail:FuzzGoMailNetCost` | dials other than the configured host:port, client bytes written versus read |

Run one with `GOMAXPROCS=2 go test -run '^$' -fuzz '^FuzzURITemplateCost$' -fuzztime 4m -parallel 2`
in its harness directory. A failure is a candidate: replay it, read the code
path, and move the saved input out of `testdata/fuzz/` into the private tree
before anything else.
