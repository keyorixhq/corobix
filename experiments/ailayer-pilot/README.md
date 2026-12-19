# AI-layer pilot: step 1 for kin-openapi and go-jose

Map of two libraries for the AI-guided harness pilot (same shape as the pkcs7 step 1). Private: this holds third-party
defect pins and must not be copied into a public repository. Session: AILAYER-PILOT-MAP-1.

Pinned versions: kin-openapi v0.154.0 (what Keyorix uses; also the latest release), go-jose v4.1.4 (what the Keyorix module graph
selects; Keyorix does not import it) and v4.1.9 (latest). See `<lib>/versions.tsv`.

**Headline facts**
- Keyorix has no production caller of either library. kin-openapi is used by tests only (contract tests, fuzz targets,
  the `contracttest` helper package that only tests import). go-jose is not used by Keyorix at all.
- No kill rate is recorded for any kin-openapi or go-jose target; nothing was run to get one.
- 17 advisories published after 2026-06-30 are pinned (13 kin-openapi, 4 go-jose); every pin was checked out and verified.

## Layout

| path | what |
|---|---|
| `<lib>/api-<version>.tsv` | every exported function and method: package, file, line, receiver, name, signature, input class consumed, one-line doc |
| `<lib>/reachability.md`, `reach-uses.tsv`, `reach-linkage.txt`, `reach-overrides.tsv` | which symbols Keyorix calls (file and line), prod vs test, whether anything is linked into a binary |
| `<lib>/inventory.md`, `targets.tsv`, `gaps.tsv` | existing targets and oracles, kill rates, gap list with priority per symbol |
| `<lib>/advisories.md`, `pins.tsv`, `advisories-all.tsv`, `classes.tsv`, `pin-verification.tsv` | retro-discovery pins, defect classes, `git rev-parse HEAD` per pin |
| `pin.sh <lib> <advisory-id>` | checks the vulnerable commit of one advisory out into a scratch directory |
| `tools/` | scripts and the two small Go tools (`tools/gotools/apimap`, `tools/gotools/reach`) |

`<lib>` is `kin-openapi` or `go-jose`.

## Re-running

Needs: bash, git, curl, jq, Go, network access to github.com, proxy.golang.org and vuln.go.dev. Scratch output goes to
`.scratch/` of the repository (override with `AILAYER_SCRATCH`); every script logs actions, skips and errors to stderr and to
`.scratch/ailayer-pilot.log`. Run from the repository root:

```
experiments/ailayer-pilot/tools/apimap.sh <lib>                         # API map (bare mirror of upstream under .scratch/upstream)
experiments/ailayer-pilot/tools/reach.sh <lib> <keyorix-checkout>        # reachability; checkout is a read-only clone of keyorixhq/keyorix
experiments/ailayer-pilot/tools/gaps.sh <lib>                            # gaps.tsv from api + reach-uses + targets.tsv
experiments/ailayer-pilot/tools/advisories.sh <lib>                      # advisories-all.tsv and pins.tsv from the Go vulnerability database
experiments/ailayer-pilot/tools/advisories-md.sh <lib>                   # advisories.md from pins.tsv and classes.tsv
experiments/ailayer-pilot/pin.sh <lib> <GO-id|GHSA-id|CVE-id>            # check out one vulnerable commit
experiments/ailayer-pilot/tools/pin-all.sh <lib>                         # check out and verify all pins
```

`targets.tsv`, `classes.tsv`, `reach-overrides.tsv` and `versions.tsv` are hand-written inputs; the rest is generated. The
reachability numbers are for Keyorix commit `4e41c8a265ee111be0bbdbd7d562a5d5a23daa29` (recorded in `reach-linkage.txt`);
re-running against a later commit changes `reach-uses.tsv`.

## Method notes and limits

- The AST tools use go/parser and go/ast only. Nothing from the libraries is built or run; only the two tools in
  `tools/gotools` are built. API walk skips `internal/`, `testdata/`, `vendor/`, nested modules and `_test.go` files.
- `reach-uses.tsv` resolution: `exact` (qualified by the import name), `inferred` (method on a variable whose type was derived),
  `candidate` (name match only, at most 3 receiver types; not evidence of a call). Interface dispatch is not resolved, hence
  `reach-overrides.tsv`. Methods called through variables the walk cannot type are missed, so the use lists are lower bounds;
  the linkage result (`go list -deps`, metadata only) is not affected by that.
- Advisory source is the Go vulnerability database, not the GitHub advisory API (the session's GitHub access does not allow it).
  Consequences: no severity column ("unavailable"), and "published" is the Go database date; the fix-commit date is also checked
  against the cutoff. Advisory text, reproducers and diffs are not copied. Defect classes are from titles, symbol lists and fix
  locations, not from fix diffs.
- go-jose: `jose-util/generator`, `testutils/*` and `cryptosigner` appear in the API map because they are importable packages of
  the module; they are not library surface worth fuzzing (see `go-jose/inventory.md`).

## What was NOT done

- No fuzzing, mutation or health run, no harness executed, no model call, no kill rate measured.
- The pkcs7 step-1 document and the pre-registration draft (`2026-12-18-pre-registration-draft-ai-guided-layer-experiment-before-run-for-talks.md`)
  were not available in the session's filesystem, so the layout follows the brief and the classification is not cross-checked
  against the draft. The draft was not edited.
- Severity and GHSA published dates (GitHub advisory API not reachable).
- Backup library (gopacket SCTP) is out of scope.
