# Pre-registration: what counts as success

Written and committed before the real-world demo was run. Do not edit after the
first run of `demo/sqlite`; add a dated addendum instead.

## Claim under test

A set of small oracles finds cgo-specific defect classes that Go's native
fuzzing cannot see, with no false positives on correct code.

## Success rule

All three must hold; otherwise the outcome is recorded as **did not pay off**.

1. **Planted bugs.** Every planted bug in `internal/badlib` is caught by its
   designated oracle on the platforms where that oracle can run (matrix in the
   README). A bug that an oracle cannot catch on this Mac because the sanitizer
   is unsupported there counts as *not run*, not as caught.
2. **Controls.** Every fixed twin produces zero findings from every oracle,
   over the same inputs and iteration counts as the bug.
3. **Real library.** `demo/sqlite` runs the oracles against
   `github.com/mattn/go-sqlite3 v1.14.47` (the version Keyorix's go.mod carries)
   within 15 minutes on the Mac. Each oracle must end either clean, or with a
   finding that is *characterised*: reproducible with a program of at most 30
   lines and classified as defect, by-design behaviour, or false positive of the
   oracle. A finding that stays unexplained fails the rule.

## Rules for the run

- Short runs, at most 2 cores; not on a shared server.
- A suspected defect in a real library is written only to a private location, never to this repository, and is not reported or posted.
- Results go to `docs/FINDINGS.md` as words and numbers, including negatives.
