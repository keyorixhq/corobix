# FuzzXASN1Differential example (structure-only)

`prompt.md` is the rendered prompt for `FuzzXASN1Differential`
(`targets/libs/fuzz_test.go`, library `github.com/go-webauthn/x/encoding/asn1`
v0.4.1). No model was called and no seed was generated.

**Limitation.** `structure-only.cover` is a zero-count profile: it came from
`go test -run '^$' -coverpkg=<lib>` in `targets/libs`, so no harness code ran
and every block counts as uncovered. The blocks listed in `uncovered.json` and
in section 4 of the prompt are therefore the largest blocks of the library, not
the real plateau frontier (every `frontier`/`distance` is empty/-1).

Before any model call, re-render from a real profile of a plateaued run on the
isolated runner (commands in `../../README.md`). The rendering is
deterministic, so the same real profile gives the same prompt.
