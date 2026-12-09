# Recall benchmark, step 1: static check of the 20 entry points (2026-12-09)

Private (corobix-private). No fuzzing was run. Machine: the Mac, engine `crbx-fz 0.1.0-dev` built from `engine-chain` at 5ee8c8a (same as E1-E3), Go 1.27.4.

## Question
For each of the 20 verified fixed bugs in `docs/benchmarks/recall-targets.yaml`: does the engine's API inventory list the entry-point symbol(s) the benchmark names, and does it mark them `fuzzable`? A symbol the generator calls `not_fuzzable` cannot get a harness today, whatever the bug is.

## Method
`experiments/recall/prep.py` fetches the vulnerable and the fixed tree of each target from the Go module proxy (a module path with a sub-package is mapped to its module; the 6 entries whose vulnerable side is a commit use that commit). `ready.sh` makes each tree loadable offline (`go mod tidy -e`, `go mod vendor`; B16 had no `go.mod` and got `go mod init`). `static_check.py` runs `crbx-fz discover --inventory` on the package directory of the vulnerable tree and looks up the named symbols (match by package qualifier and symbol name). All 40 trees fetched with no error.

## Result: 7 of 20 targets are reachable by the generator
Reachable: B04, B07, B08, B09, B10, B11, B19.

| id | library | class | static verdict | reason |
|---|---|---|---|---|
| B01 | gopkg.in/yaml.v3 | panic | not reachable | interface{} parameter |
| B02 | gopkg.in/yaml.v2 | cpu-or-memory (resource exhaustion) | not reachable | interface{} parameter |
| B03 | github.com/go-jose/go-jose/v4 | memory (amplification) | not reachable | slice of non-byte elements |
| B04 | golang.org/x/crypto/ssh | panic | reachable | fuzzable: ssh.ParsePublicKey |
| B05 | google.golang.org/protobuf | hang (infinite loop) | not reachable | unsupported parameter type |
| B06 | golang.org/x/text | hang (infinite loop) | not reachable | no input parameter (scalar-only) |
| B07 | golang.org/x/text | panic (out-of-bounds read) | reachable | fuzzable: language.ParseAcceptLanguage, language.Parse; other named symbols not fuzzable |
| B08 | golang.org/x/net/html | hang (infinite loop) | reachable | fuzzable: html.Parse, html.ParseFragment; other named symbols not fuzzable |
| B09 | golang.org/x/image/tiff | panic | reachable | fuzzable: tiff.Decode |
| B10 | github.com/ulikunitz/xz | hang (infinite loop) | reachable | fuzzable: xz.NewReader |
| B11 | github.com/tidwall/gjson | panic (slice bounds out of range) | reachable | fuzzable: gjson.Get; other named symbols not fuzzable |
| B12 | github.com/buger/jsonparser | panic (out-of-bounds read) | not reachable | variadic function |
| B13 | github.com/buger/jsonparser | hang (infinite loop) | not reachable | variadic function |
| B14 | github.com/gomarkdown/markdown | hang (infinite loop) | not reachable | unsupported parameter type |
| B15 | github.com/gomarkdown/markdown | panic (out-of-bounds read) | not reachable | interface or type from another package |
| B16 | github.com/dhowden/tag | panic (index out of range) | not reachable | interface or type from another package |
| B17 | github.com/graphql-go/graphql | stack overflow / infinite recursion | not reachable | no input parameter (scalar-only) |
| B18 | github.com/go-git/go-git/v5 | panic (slice out of bounds) | not reachable | needs a call chain (receiver state) |
| B19 | github.com/antchfx/xpath | hang (infinite loop, 100% CPU) | reachable | fuzzable: xpath.Compile; other named symbols not fuzzable |
| B20 | github.com/go-jose/go-jose/v4 | stack overflow (fatal) | not reachable | slice of non-byte elements |

Blockers among the 13 unreachable targets (first not-fuzzable reason of each):
- interface{} parameter: 2
- slice of non-byte elements: 2
- unsupported parameter type: 2
- no input parameter (scalar-only): 2
- variadic function: 2
- interface or type from another package: 2
- needs a call chain (receiver state): 1

## How to read this
- "Not reachable" is a statement about the generator, not about the bug: the bug may be easy to find by hand with a harness that builds an `interface{}` target, a proto message or a reader.
- The names in `recall-targets.yaml` are the benchmark's own description of the entry point; I matched them by symbol name and did not check that each symbol is the one the advisory is about. A target counts as reachable if at least one named symbol is fuzzable, which can overstate reach (for example B07, B08 and B11 have a second named symbol that is variadic).
- This check says nothing about whether the engine would find the bug: that is the run in `2026-12-09-recall-run-prereg.md`.

## What it means for the AI-guided part
The types that block 13 targets (an `interface{}` output parameter, slices of non-byte elements, parameters of types from other packages, variadic functions, no input parameter, receiver state) are exactly where rule-based generation stops and where a model could propose a harness body behind the v1.1 guards (compile, run, planted-defect check). This gives the AI layer a measurable first job: raise the reachable count from 7 of 20 with every guard in place.
Next steps: the pre-registered run on the 7 reachable targets; then, as separate experiments, one blocker class at a time. The seven classes block 2 targets each (one blocks 1), so no class dominates; start with the class that is cheapest to make safe, not the biggest.
