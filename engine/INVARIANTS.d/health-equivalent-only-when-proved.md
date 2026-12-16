# health labels a survivor `equivalent` only when it is proved

`health.classifier.equivalent` answers yes for four proofs only: the changed source has the original's token
stream; the place is in the body of an `if` whose condition the type checker evaluates to a constant that
excludes it; the place is a comparison of two constants whose value the changed operator keeps; the place
follows a `return` in its statement list and no file of the package has a `goto`. Anything else, an
unparseable package, a node not found, a read error, is NOT equivalent. Reach (coverage) never makes a
survivor equivalent; `not-reached` and `reachable-unobserved` are coverage facts, not behaviour claims.

Guarded by `health/class_test.go` (fixture `health/testdata/survclass`): copies that must stay
not-equivalent (a changed constant condition, `3 < 3`, a live branch under `if on`, `u >= 0`) fail when a proof is loosened.
Limits: the package is checked with the host's build constraints and without its imports.
