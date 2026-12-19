# plateau-seeds

Offline, non-gating tooling for the "plateau breaker": when a fuzz target stops
finding new coverage, show a model exactly which branches are unreached and
what a seed file looks like, then keep only the returned seeds that add
coverage. The model never runs in the per-exec loop and none of these tools
calls a model or touches the network.

Design and the (unrun) experiment are in [PREREG.md](PREREG.md).

```
coverage profile + source ──uncovered──> uncovered.json ──prompt──> prompt.md
                                                                       │ (person / approved job sends it)
candidates/ (untrusted files) <────────────────────────────────────────┘
        │
      intake ──> quarantine/ + manifest.json ──keep (isolated runner only)──> kept seeds + keep.json
```

Go module `github.com/keyorixhq/corobix-private/experiments/plateau-seeds`
(own `go.mod`, stdlib only). Build: `go build -o bin/ ./cmd/...` then use the
four binaries; `go test ./...` runs everything on any host.

## Tools

| Tool | Reads | Writes | Executes harness/seeds |
|---|---|---|---|
| `uncovered` | coverage profile, Go source | JSON | no |
| `prompt` | that JSON, harness source | one prompt file | no |
| `intake` | candidate files (as data) | quarantine dir + `manifest.json` | no |
| `keep` | quarantine + manifest, corpus | kept seeds + `keep.json` | **yes** (isolated runner only) |

### uncovered

```
uncovered --profile cover.out --target FuzzX --rank --top 40 \
  --map github.com/org/lib=/abs/path/to/lib -o uncovered.json
```

Each uncovered block carries its guarding conditions (enclosing `if`/`else`,
`switch` case, `for`/`range`, and negated early-exit `if`s before it). With
`--rank`: blocks whose guard is reached by existing inputs first (frontier),
then nearest to covered code, then largest. A profile file with no `--map`
entry is an error, never skipped.

### prompt

```
prompt --uncovered uncovered.json --harness targets/libs/fuzz_test.go \
  --func FuzzX --map github.com/org/lib=/abs/path/to/lib -o prompt.md
```

Same inputs give a byte-identical prompt. The template is
`internal/prompt/prompt.tmpl` (embedded, tested equal to the committed file).
The seed-format section comes from the harness `f.Fuzz` signature; `f.Add`
literals are listed as "do not repeat".

### intake

```
intake --harness targets/libs/fuzz_test.go --func FuzzX \
  --in candidates/ --quarantine quarantine/
```

Strict corpus v1 parse (header, one `type(literal)` per argument, types match
the harness, no comments/calls/concatenation), size caps (64 KiB file,
32 KiB payload, 500 files by default), sha256 dedup against accepted files and
the harness' own seeds. Accepted files are written as the tool's own canonical
re-encoding, named by sha256 (dir 0700, files 0600); the original bytes are
never copied. Logs and manifest carry names, hashes and reasons only, never
contents. A quarantine that is non-empty, equal to or inside the input is
refused.

### keep

Executes the harness over the seeds, so: **never on the Mac, never outside an
isolated runner.** The tool refuses on darwin and unless
`PLATEAU_KEEP_ISOLATED=1` is set. It verifies each candidate's sha256 against
the manifest, replays under coverage, picks seeds greedily by coverage gain,
re-replays the kept set to confirm the gain, and reports the delta. A replay
that fails the harness is recorded, not kept.

Exact command for the later run on pve01 (once a person has approved it;
pve01 is currently reserved by HEAD2HEAD-1, and no run has been made):

```
PLATEAU_KEEP_ISOLATED=1 /abs/path/bin/keep \
  --pkg /abs/scratch/checkout/targets/libs --func FuzzXASN1Differential \
  --coverpkg github.com/go-webauthn/x/encoding/asn1 \
  --corpus /abs/path/to/current/corpus/FuzzXASN1Differential \
  --quarantine /abs/path/quarantine --out /abs/path/keep-out \
  --include 'go-webauthn/x/encoding/asn1'
```

`--pkg` must be a disposable checkout: `keep` writes
`testdata/fuzz/<Fuzz>` into it.

## Safety model

- Model output is untrusted data. It is parsed, never evaluated; only the
  tool's canonical re-encoding of an accepted file is ever replayed.
- The only code path that runs a harness is `keep`, behind the isolation guard.
- Tested on synthetic data only (`testdata/`): the `GoTest` replayer's argument
  builder and guard are unit tested, its `go test` execution was not run in
  this change.

## Example

`examples/FuzzXASN1Differential/` holds a rendered prompt for a real stalled
target. It was rendered from a **structure-only** (zero-count) profile, see
`NOTE.md` there; re-render from a real profile before sending anything.
