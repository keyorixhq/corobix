# Harness template catalog (AI-HARNESS-2)

Status: measurement only. Nothing here generates, builds or runs a harness,
calls a model or changes the engine. The question answered: of the exported
functions `crbx-fz discover` cannot cover (132 non-trivial of 171 uncovered, in
pkcs7, jwt-v5, btree and go-toml-v2), how many could a closed list of
deterministic templates cover, so that the AI experiment of
`ai-harness-generation.md` starts from the residue the templates leave.

Tool: `ops/harness-gap/run.sh OUTDIR` (`-templates`). It reads package types
and syntax through go/packages and go/types only. Per function it writes a
verdict, the template, and either the recipe or the reason none applies, to
`templates.tsv`. Data of the run described below: `ops/harness-gap/data/`.

## Verdicts

- `template`: every parameter and the receiver have a recipe from the list
  below, derived from types and the module's own declarations.
- `residue`: a parameter has no recipe, and the types say why (code `R-*`).
  A template cannot fix it; this is the model's input.
- `unclear`: the types do not decide it (code `U-*`). Not counted as residue
  or as template.

A `template` verdict says an applicable recipe exists. It does NOT say the
generated harness builds or catches defects: that is not measured.

## Catalog (closed; each class has a precondition and a sketch)

| class | precondition (AST/types only) | harness sketch | added because |
|---|---|---|---|
| LITERAL | parameter types are scalars, strings, byte slices, slices/maps/arrays of those, structs with exported fields of those; `map[string]any` and `[]any` through a json-decoded filler | decode fuzz bytes into the parameters, call | base filler |
| CALLBACK | a `func` parameter (or variadic option funcs) whose results are all non-`any`, or a named func type that has a module producer | pass a recorder closure returning seeded values, or the module's own option func | brief |
| TIME | `time.Time`, `time.Duration` parameters, or a clock func parameter | build from fuzz int64 (`time.Unix`, `Duration(n)`), or a fixed-clock closure | brief |
| IFACE | an interface parameter with at least one same-module implementation usable from the package | pick an implementation by a selector byte, build it with LITERAL | brief |
| CHAIN | a method whose receiver is built by a constructor, package var, a producer method of another type, or a zero value plus an init method | call the constructor/producer/init in order, then the method | brief |
| GENERIC | a generic function or method | instantiate with `int`, then `string` (types.Instantiate), then apply the other classes | data: 24 btree functions, all generic |
| STDLIB | a parameter of a stdlib type with a known builder (`*http.Request`, `io.Reader`, `io.Writer`, `bytes.Buffer`, ...) | build with the builder over fuzz bytes | data: `request.*` needs `*http.Request`, `toml.Encoder` a writer |

Classes not added, as the data did not ask for them: cgo (0 functions), mocks
for foreign interfaces, state-machine sequencing.

Where a function qualifies for several classes the script reports a primary
one (precedence GENERIC, CALLBACK, TIME, IFACE, STDLIB, CHAIN, LITERAL as
listed in `templates.go`) and all of them in `all_templates`.

## Residue codes

| code | meaning |
|---|---|
| R-any | a bare `any` parameter: the concrete type is known only from docs |
| R-callback-any | a callback returns `any` (key funcs): same reason, one level in |
| R-foreign | a struct or an interface with unexported methods of another package (`x509.Certificate`, `testing.TB`) and no builder |
| R-comparator, R-no-impl, R-generic, R-other | codes implemented, count 0 on this data |
| U-zero-value | an unexported-state type with no constructor, producer or init in the module |

## Measured result (132 functions, run over module-cache versions of the four libraries)

| library | template | residue | unclear | total |
|---|---|---|---|---|
| pkcs7 | 0 | 3 | 0 | 3 |
| jwt-v5 | 30 | 6 | 0 | 36 |
| btree | 44 | 0 | 0 | 44 |
| go-toml-v2 | 34 | 13 | 2 | 49 |
| **all** | **108** | **22** | **2** | **132** |
| public packages only | 101 | 10 | 2 | 113 |

Of the 108 `template` verdicts, 77 are firm and 31 are conditional: they need
at least one of three conventions (json-decoded `any` filler, zero value plus
an init method, a producer method that needs earlier calls). 44 have no
parameter of their own, and in 32 of those the receiver comes from a chain,
so a fuzzer has little to vary there (weak harnesses). Per reason and per
class counts are in `templates-summary.md` of the data directory.

Check against the 13 hand verdicts of AI-HARNESS-1 (written to
`ops/harness-gap/hand-verdicts.tsv` before the script ran): 13 of 13 agree.
The first run gave 12 of 13: a script bug (an instantiated generic receiver
lost its method signatures), fixed with `Named.Origin()` and `Named.Method(i)`.
The fix was made from the type rules, not from the hand answer, but the
count was seen before the fix; treat 13/13 as a check on the script, not as
independent validation.

## First model experiment (restated, for the go/no-go decision)

Size. The public residue is 12 functions (10 residue + 2 unclear), not 132.
The 10 internal/test-support residue functions are mostly `assert.*` over
`testing.TB`, which are test helpers and not worth fuzzing. So 20 residue
functions do not exist; the experiment is 15 residue/unclear functions plus
5 controls.

Functions (all named, from `templates.tsv`):

Residue and unclear (15):
1. pkcs7.PKCS7.Decrypt
2. pkcs7.PKCS7.VerifyWithChainAtTime
3. pkcs7.PKCS7.VerifyWithOpts
4. jwt.Parser.Parse
5. jwt.Parser.ParseWithClaims
6. jwt.Token.SignedString
7. request.ParseFromRequest
8. request.ParseFromRequestWithClaims
9. toml.Encoder.Encode
10. toml.Marshal
11. toml.DecodeError.Key (unclear)
12. toml.StrictMissingError.Unwrap (unclear)
13. test.MakeSampleToken (test-support, R-any)
14. testsuite.Marshal (internal, R-any)
15. testsuite.ValueToTaggedJSON (internal, R-any)

Controls, template verdicts that rest on a convention (5): the model is run on
the same input and its answer is compared with the recipe the script gives, to
see whether the conventions hold:
16. jwt.Parser.ParseUnverified (json-any)
17. jwt.Validator.Validate (json-any; hand verdict T)
18. request.WithClaims (json-any)
19. jwt.MapClaims.GetAudience (json-any, no own input)
20. tracker.KeyTracker.Push (zero value plus init method, state-dependent producer)

Model input per function: the signature and the types it mentions
(declarations only), the doc comment, the same-module `_test.go` callers of
the function, the template attempt and its failure code. Not the function body
(AI-HARNESS-1 section 3.3 keeps the body out).

Success per function is the rule of `ai-harness-generation.md` section 3.5,
unchanged: the harness builds and `harness` validates it, passes `health`
at or above the kill-rate threshold, and catches a planted defect. A harness
that builds but fails the second or third check is a failure.

Thresholds. AI-HARNESS-1 set: at least 10 of 20 succeed, below 6 of 20 stop,
and none of 5 "not worth a harness" controls is accepted. It sized the 20 as
5 mechanical + 10 judgement + 5 controls. The measurement changes the mix:
the judgement group is only 15 functions (12 public), and the mechanical group
is large (108). Proposal:
- the 15 residue/unclear functions are the counted set. Succeed at least 8 of
  15 (about the same ratio as 10 of 20 on the counted functions), stop below
  5 of 15 (6 of 20 scaled and rounded down). With 15 the margin between
  "decisive" and "noise" is one function, so a result of 5 to 7 is reported
  as inconclusive, not as pass or fail.
- the 5 convention checks (16 to 20) replace the "5 mechanical" ones. They are
  not counted toward the thresholds. If the model's harness contradicts 3 or
  more of them (the template recipe would not work), the template count is
  reported as 77 firm, not 108.
- the 5 negative controls of AI-HARNESS-1 (accessor/scalar-only functions,
  picked from `functions.tsv` before the run) stay as they are: none may be
  accepted.
These thresholds are a proposal for Andrei's decision, not a measured value;
like the originals they are guesses.

What this does not answer: whether a harness that the model writes finds
defects, and whether templates build. Both need the build/mutation step that
is out of scope here.
