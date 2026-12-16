# vdiff recall run: does `crbx-fz vdiff` list a planted difference?

Second half of VDIFF-SWEEP-1. **A recall run is a measurement on a rig. It needs the owner's explicit "yes" and `GATE=ALLOW`. Nothing in this repository runs it; the tests use an invented fixture module only.**

## Commands (owner, on the rig, isolated zone, no network)

1. Pick a pinned tree `PINNED` (module root), the other-version tree `OTHER` (a plain checkout of the version to compare with; it is copied, never changed), a target id `ID` (`crbx-fz discover PINNED`), and a directory `INPUTS` of kept inputs. Name the inputs that should expose a plant by digest (`sha256sum FILE | cut -c1-12`).
2. Write `ENTRIES.tsv` (one tab separated row per planted difference: `id patch expect digest [note]`, `expect` = `fixed-in-latest`, `regression-in-latest`, `behaviour-change` or `missed-by-design` with a note) and the patches (`patch -p1` against `OTHER`) next to it.
3. `GOGC=off GOMAXPROCS=2 GOPROXY=off crbx-fz vdiff plant --isolated --target ID --input INPUTS --against OTHER --entries ENTRIES.tsv [--allow ALLOW.tsv] [--json] PINNED`
4. Exit 0: every counted entry detected (or its miss named in `ALLOW.tsv` with a reason). 1: a miss, wrong class or broken by-design premise. 2: usage, stale allowlist row or harness error (patch does not apply, unknown digest, build failure, the input already differs without the patch).

## What the number proves, and what it does not

- `recall D/N` says: of N invented patches that change the other version, D were listed by vdiff for the input named in the entry, with the expected class. Always quote N.
- Not proved: that vdiff lists real upstream changes. Plants are small, invented and written knowing what vdiff compares; a real change may need an input nobody kept. The recall depends on the inputs in `INPUTS` reaching the patched code: a plant the inputs never reach is a `missed` that measures the corpus, not the tool.
- By design vdiff compares a pointer, map or struct result on the result word alone; such plants belong in `missed-by-design` and are reported apart. They are not in the denominator, so the recall does not hide them: read that count too.
- Two builds that both panic or hang on an input are not compared, so a plant that changes only the panic text is invisible.
- A difference is a lead for a person to read, not a finding.
