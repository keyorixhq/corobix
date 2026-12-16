# SAST as a candidate source for the triage loop (ENG-10)

Status: design plus the wiring that exists in `engine/sast` and `crbx-fz sast-import`. No scanner is run by
any of it. Gosec, Semgrep and CodeQL are installed and run later by the owner, in an isolated zone.

## 1. What a SAST result is here

A SARIF 2.1.0 result from gosec, Semgrep or CodeQL is a **candidate**: a place a tool pointed at. It is not
a finding. It never gets a verdict, a class other than `unclassified`, a KFZ id, or a place in the
registry on its own. It becomes a finding only if a person (or, later, ENG-11 plus a reproducing fuzz
input) confirms it, and then it is recorded under the confirmation's own source, not the SAST one.

| field | value |
|---|---|
| mark | `sast:<tool>:<rule>`, e.g. `sast:gosec:G104`, `sast:codeql:go_path-injection` (tool lower-cased, both parts reduced to `[a-z0-9._-]`, at most 80 bytes each; `sast.Mark`) |
| class | `unclassified` (triage has no class for a static result and is not changed) |
| rating | the rubric's `NEEDS HUMAN` |
| level | SARIF level: error, warning, note, none |
| place | module-relative file, start and end line, enclosing function name |

Reading is strict (`sast.Parse`): version must be 2.1.0, every result needs a rule id, a level from the SARIF
set and a location; a location outside the module root (absolute elsewhere, `..`, remote URI) refuses the
whole file. Bounded: 64 MiB of file, 200000 results; over either, the file is refused, not truncated. No
network, no execution; the `snippet`, `contextRegion` and code-flow texts are never read.

Function names come from the tool (SARIF `logicalLocations`, kind function or method, only if it is a plain
Go identifier) or, when `--module` is given, from parsing the module's own `.go` files with `go/parser`
(no type check, no build) and keeping the name of the function whose line span holds the result. A file that
does not parse leaves the function empty.

## 2. Dedupe against fuzz findings

Key: `(file, function, line range)`. A SAST candidate is flagged `duplicate_of_fuzz` when a fuzz finding
record (`crbx-fz.finding/v1`, `location.file`, `location.line`) sits at the same place:

1. same file, and
2. same function when both sides know one, else overlapping line ranges.

The flag never removes the candidate (a fuzz crash and a static rule agreeing is information) and never
promotes it. Inside one SARIF file, results with the same tool, rule, file and line range are collapsed
(`sast.Dedupe`) and the number dropped is printed. Known limit: function-level match is coarse; two defects
in one function look like one.

## 3. Features-only export

For anything that leaves the closed folder, a candidate is one row: `mark, tool, rule, level, file, func,
start_line, end_line, duplicate_of_fuzz` (`sast.Features`, `sast.TSV`, `crbx-fz sast-import --json|--tsv`).
No message (it is the tool's text and may quote code), no snippet, no source text, no absolute path.

## 4. Command

`crbx-fz sast-import [--module DIR] [--findings DIR] [--json|--tsv] FILE.sarif`: parses, prints counts by
tool/rule/level and one line per candidate. Read only: it writes nothing. The older `sast ingest|compare`
stay (ingest can still write a candidates file; compare does the seen/not-seen line overlap).

## 5. Registry rules

- SARIF is **never uploaded to a public service for keyorix**. Project doc 2026-12-07 (SARIF upload policy):
  private repo, no public upload; GitHub code scanning on a public repository shows class, file and line of an
  unfixed bug to everyone. The CI template keeps upload off by default and this design does not change that.
  (That document is not in this repository; the rule is restated here from the task brief.)
- Third-party SAST results (what gosec, Semgrep or CodeQL say about a library that is not ours) are **not
  published**: not in the public registry, not in STATS, not in talks, except as the aggregate table of
  section 6 with no file, line or rule detail for an unfixed defect.
- Scanner output files are treated as data containing code locations: kept in the private tree only.
- Public libraries only for measurements, never keyorix code (as ENG-SAST-EVAL).

## 6. Measurement plan on planted defects

Input: the `crbx-fz plant` defects directory (`defects.tsv` with `id, target, lib, difficulty`, and
`patches/<id>.patch`). For each defect:

1. `plant` result for fuzzing: `killed-by-seeds`, `killed-by-fuzz` or `survived` (`results.tsv`). Fuzzing
   "sees" the defect on either kill; `harness-error` and invalid rows are excluded, not counted as survived.
2. Per tool, one SARIF run on the **patched** tree (the scanner is run by the owner on each patched copy, or
   once on a tree with all patches only if the patches do not overlap): `sast compare` marks a defect SEEN
   when a result of that file overlaps the changed lines (`--window` 0 for the main table; 3 as a second
   column). The same tools are also run on the clean tree, and a result present there at the same place is
   not credited (it would be a result the patch did not cause).

Table the report prints (exactly):

```
id    difficulty  fuzzing  gosec  semgrep  codeql  only-fuzzing  only-sast
P01   easy        KILLED   -      SEEN     -       no            no
...
total (N valid)   K/N      a/N    b/N      c/N     x             y
```

Cells: fuzzing `KILLED|SURVIVED|EXCLUDED`; each tool `SEEN|NOT-SEEN|NOT-RUN` (never an empty cell for a tool
that was not run). `only-fuzzing` = fuzzing KILLED and no tool SEEN; `only-sast` = at least one SEEN and
fuzzing SURVIVED. A footer lists tool versions and rule sets used, and the number of results on the clean tree
per tool (the noise floor), because SEEN with no cost side would flatter the tools.

## 7. Not claimed

- SEEN is line overlap, not that the result is about the defect or that its message is right. No claim of
  detection, only of co-location.
- No recall or precision number for a tool: the planted set is small and written by us; difficulty levels are
  our own. No claim about real-world bugs; ENG-SAST-EVAL covers that separately.
- No claim that fuzzing is better or worse than SAST: they see different classes; the table says which.
- A dedupe match is not proof of the same root cause.
- LLM triage of SAST output (ENG-11) and the three-way comparison with LLM review (ENG-12) are not done here.
- Nothing here has been run on real scanner output; the tests use invented documents. Real gosec, Semgrep and
  CodeQL SARIF may differ in details (tests include a gosec-style string line number; others are untested).
