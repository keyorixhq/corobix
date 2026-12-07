# archdiff: cross-architecture / build-flag differential and determinism oracle

Same input, same code, same Go toolchain, different execution environment must give
the same observable result. archdiff replays a corpus on a matrix of variants
(GOARCH, `-N -l`, GOAMD64, `-tags purego`, `GODEBUG=cpu.all=off`, GOMAXPROCS, GOGC,
`-race`, Rosetta, a second host) and diffs a canonical result digest per input. It
also runs every input K times in-process and in 3 processes with different input
orders (different map seeds, heap history, ASLR) and flags instability.

Rules were fixed before the first run: read [PREREG.md](PREREG.md) first (it has an
amendments list). Results: [RESULTS.md](RESULTS.md).

## Pieces

| path | what |
|---|---|
| `rt/adx_rt.go`, `rt/adx_main.go` | stdlib-only runtime: digest object `AdxD`, registry, deterministic mutator, corpus runner, `go test` entry point `TestAdxRun`. Every identifier is `Adx*`/`adx*`. |
| `adapters/<name>/adapter.go` | per-library adapter: `AdxRegister(name, seeds, func(in, d *AdxD))` feeds everything observable to `d` (`Any`, `Err`, `Bytes`, `Str`, `Int`, `Bool`, `F64`, `Note`). `target.json` says which package dir it is injected into and where seed corpora live. |
| `archdiff.py` | driver: build matrix, materialise corpus once, run, diff, confirm alone in fresh processes, classify, minimise, report. `remote-batch` is what runs on pve01. |
| `planted/` | planted defects P1..P5 and controls (validation). |
| `tools/genparsers.py` | generates an adapter that calls every string/[]byte parser function of a package (used for DashDiag collectors). |

No target module is modified. The runtime and adapter are injected as
`zz_adx_*_test.go` with `go test -c -overlay`, so adapters can call unexported
helpers of the package under test. All binaries are cross-compiled by one toolchain
(the Mac's), so a compiler-version difference cannot masquerade as an
architecture difference. linux/amd64 binaries are rsynced to pve01 and run there
under `nice -n 19 taskset`.

## Use

    # validate the tool itself (planted defects + controls)
    archdiff.py validate --profile full

    # a harness package
    archdiff.py run --adapter uw1-pkcs8 --profile quick --work /tmp/w
    archdiff.py run --adapter uw1-cbor  --profile full  --work /tmp/w     # adds pve01 variants

    # linux-only packages (DashDiag collectors): linux/amd64 variants only
    python3 tools/genparsers.py ../dashdiag-archdiff/internal/collectors linux amd64 adapters/dd-linux --seeds-out /tmp/seeds --name dd-linux
    archdiff.py run --adapter dd-linux --profile linux --src /tmp/seeds

Profiles: `quick` (Mac variants), `full` (+ pve01), `linux` (pve01 only), `darwin`.
`adapters/kx-*` expect sibling worktrees `../keyorix-archdiff`; `dd-*` expect
`../dashdiag-archdiff` (both `git worktree add --detach <dir> origin/main`).

## Reading a result

Per target: inputs, depth (share of inputs that got past the first-stage parse; low
depth means a clean result says little), flagged inputs, and classified findings with
the evidence and a minimised reproducer. Classes C0..C10 are defined in PREREG.md.
Findings that look security-relevant must not be committed; they go to the private
notes file.

## Limits (honest)

- linux/arm64 is not run (no Docker daemon on the Mac, no qemu-user on pve01). The
  arm64 side of cross-arch comparisons is darwin/arm64, so a divergence there can also
  be an OS difference; C9 reports that ambiguity instead of resolving it.
- pve01's CPU (i7-6700) has FMA/AVX2/BMI2 but no SHA-NI, so `cpu.all=off` changes
  fewer stdlib code paths on amd64 than on the arm64 Mac.
- Mutation is byte-level and shallow. A clean result covers the corpus plus those
  mutants, not the input space.
