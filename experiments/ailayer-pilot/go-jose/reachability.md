# go-jose/v4: reachability from Keyorix

Library `github.com/go-jose/go-jose/v4`. Keyorix commit scanned: `4e41c8a265ee111be0bbdbd7d562a5d5a23daa29` (main, read-only clone).
Data: `reach-uses.tsv` (header only: no uses), `reach-linkage.txt`. Scripts: `tools/reach.sh`.

## Conclusion

**Keyorix does not use go-jose.** None of the 7690 tracked Go files imports it (production or test), and no package of it
is linked into any of the 44 `main` packages or needed by any test of the root, `cli` or `operator` modules. It is in the
module graph at v4.1.4 only through requirements of other dependencies (`go list -m` selects v4.1.4), it is not in
Keyorix's `go.mod` (neither direct nor indirect), and `go mod why -m github.com/go-jose/go-jose/v4` answers "main module does
not need module github.com/go-jose/go-jose/v4". Keyorix does its JWT handling with `golang-jwt/jwt/v5` (go.mod line 36).

So the reachability table is empty: there are no production callers, no test-only callers, and therefore no Keyorix input
class that reaches any go-jose symbol. The version column "keyorix v4.1.4" in `versions.tsv` is the build-list version, not a
version Keyorix chose.

| module dir | main packages | go-jose packages linked into mains | needed by tests | importers |
|---|---|---|---|---|
| `.` | 41 | 0 | 0 | 0 |
| `cli` | 2 | 0 | 0 | 0 |
| `operator` | 1 | 0 | 0 | 0 |

Consequence for the pilot: go-jose is a pure external-library exercise (retro-discovery of published defects), not a library
whose bugs matter to Keyorix. Priorities in `inventory.md` are therefore ranked by plausibility as fuzz targets, not by Keyorix reach.
Decision for the owner is in the PR description and the session report.
