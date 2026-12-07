# Taint oracle: pre-registered validation rules

Written and committed BEFORE any validation run (the commit timestamp is the
evidence). Mechanism state at this commit: overlay generator, core package and
hook wiring exist and compile; one smoke test of the overlay on a 3-line spike
(os/exec/net hook fires) was run. No positive control, planted, negative or
overhead run has been executed.

## Design choice test (done before this file, recorded for honesty)

Chosen: `go build -overlay` patching of the standard library (hooks at the
stdlib sink funnels + a new std package `runtime/taintsink`). Rejected
candidate: go/ast rewriting of call sites in a copied module. Reasons to be
checked, not assumed, in the report: (a) call sites inside third-party
dependencies need a vendored+rewritten copy of every dependency; (b) method
sinks (`(*sql.DB).Query`, `(*net.Dialer).DialContext`, `(*exec.Cmd).Start`,
`(*http.Client).Do`) need type information to rewrite; (c) stdlib-internal
funnels (`os.ReadFile -> os.OpenFile`, `http.Get -> dial`) are invisible to a
call-site rewriter. A sink-coverage count over the Keyorix dependency graph
will be reported as the evidence for (a)-(c).

## V1 positive control: Keyorix dynamic-secret admin_dsn local file read

* Target: Keyorix keyorixhq/keyorix, pre-fix commit = first parent of merge
  8181e513 (PR #3952). Fixed commit = 8181e513.
* Harness: fuzzes the dynamic-secret engine connect paths (postgres, mongodb,
  mysql) with an admin_dsn built from fuzz bytes. The DSN grammar (key=value,
  URL query) is known to the harness; WHICH keys read files is not. The key
  vocabulary is mined mechanically (all identifier-like string literals) from
  the driver packages' own sources, no manual filtering, and seed inputs contain
  no file-option key name. The marker is the value of the chosen key.
* Expected flows declared up front: `host` for the DSN host (the admin chooses
  the destination; SSRF is guarded separately). Nothing else is allowed.
* PASS: at the pre-fix commit, within 10 minutes of fuzzing on <=2 cores, in at
  least 2 of 3 independent runs, the oracle reports a `path` flow originating in
  a driver DSN/option parser (postgres or mongodb) AND the finding minimizes to
  a DSN containing the marker as an option value and replays 3/3.
* NEGATIVE CHECK: at 8181e513 the same harness, same budget, must report no
  unexpected `path` flow from those options (a flow there would mean the fix is
  incomplete or the oracle is wrong; either is reported).
* FAIL (reported as such): fewer than 2 of 3 runs find it. If only a
  deterministic seed that already names the key finds it, that is recorded as
  "not found without being told".

## V2 planted defects (each is a function taking a string)

P1 exec.Command(input); P2 os.Open(input); P3 net.Dial("tcp", input);
P4 db.Query("SELECT ... "+input) on database/sql with a stub driver;
P5 conditional: P2 only when input has prefix "GO" (needs the fuzzer);
P6 encoded: os.Open(hex(input)).
* PASS: P1-P4 and P6 detected in the first execution with the marker (<1 s) and
  classified command/path/host/query/path respectively; P5 detected within 120 s
  of `go test -fuzz` from an empty corpus. Any miss is a failure of the oracle.

## V3 negative controls (must be silent: zero unexpected flows, 100k iterations
each, plus one `go test -fuzz` 60 s run)

N1 marker used only as a bound SQL parameter; N2 marker written as file
CONTENT to a constant path; N3 marker hashed then used as a path component
(sha256 hex); N4 marker compared/length-checked/returned in an error and an HTTP
response body; N5 constant path/host/command with marker nowhere; N6 marker in
a URL query of a fixed host (class `urltail`, non-fatal, recorded).
Also: Expect(Path) around P2 must turn the violation into an allowed flow (kept
in Flows()), not drop it.
* PASS: zero unexpected fatal-class flows from N1-N5; N6 recorded as urltail
  and not fatal. Any hit is a false positive and is reported.

## V4 overhead

Workload: one fuzz target doing a mixed small workload (parse, 1 os.Stat, 1
sql query on a stub driver, 1 log line) on pve01, `-parallel 1`, taskset to one
core, `-fuzztime 30s`, 3 runs each, median reported:
(a) plain `go test -fuzz`; (b) overlay + hook installed, input without marker;
(c) overlay with marker embedded in every input.
* Threshold fixed in advance: (b)/(a) execs/s ratio >= 0.90 is "cheap when no
  marker is present". (c) is reported only. If (b) < 0.90 the claim is withdrawn
  and the number reported.

## Application (first pass), rules fixed now

Targets: Keyorix internal/connect, internal/dynamic, internal/config, import/
export/backup-restore entry points; DashDiag parsers that touch files or
commands; four wave-1 libs: jsonschema ($ref resolution), mongoscram/DSN
parsers, saml/xmldsig, uritemplate.
* Budget per target: deterministic seed run + >= 10 min `-fuzz` on pve01
  (nice 19, taskset within the allowed cores), repeated once with a different
  seed corpus order if the first run yields nothing.
* Marker placement: every string/bytes field the entry point accepts gets
  `taint.Str`; file-path-typed parameters of the entry point get the marker too.
* Contract allow-list is written per target BEFORE the run (in the harness
  file). Rules added after seeing a result are labelled POST-HOC in the report
  and counted separately.
* Candidate = unexpected fatal-class flow. Each candidate is minimized,
  replayed 3 times (must reproduce 3/3), then classified:
  - REAL FLOW: marker reaches a sink that is not the documented purpose of the
    field, reachable from a production entry point without harness-only state;
  - ALLOWED: the sink is the documented purpose (should have been in the
    allow-list; counted as allow-list miss);
  - HARNESS ARTIFACT: needs harness-only wiring, test hooks or non-production
    config.
* Security-relevant REAL FLOWs go only to ~/proj/taint-private/FINDINGS.md and
  the founder; crasher bytes are never pasted into chat or PRs. Product-repo PRs
  contain harnesses only.
* Honest outcome rule: if the first pass yields no REAL FLOW the report says
  the mechanism did not pay off on these targets, with the number of
  allow-list misses and artifacts it produced as the cost.

## Out of scope (stated so it is not claimed)

* `reflect`/`unsafe` sizes: a marker cannot be carried by an integer, so the
  oracle does not cover size-driven sinks; the existing fuzzguard/cost oracles
  cover allocation size.
* Taint through transformations that do not preserve marker bytes (hashing,
  arbitrary re-encoding, truncation below 8 bytes).
* Sinks that bypass the patched funnels: raw `syscall`, cgo, `unix` package
  file ops, `os.Root` methods.
