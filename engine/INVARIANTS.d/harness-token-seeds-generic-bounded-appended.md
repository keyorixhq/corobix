# Token seeds are generic, bounded, deterministic and come after every older seed

`harness.CollectSeeds` appends token seeds (`TokenSeeds`) AFTER the testdata files, test literals, PEM fixtures and
generic seeds, so a real fixture is never pushed out and the old seed prefix is unchanged. Token seeds are built from
string, rune and byte literals that the non-test Go files of the package directory and of its direct sub-directories
compare the input with (switch cases, `==`/`!=`, keys of map tables, elements of `[]string` tables, literal arguments of
`strings`/`bytes` HasPrefix and relatives). Composition is single tokens, wrapped tokens, pairs and triples joined by a fixed
separator set; at most `MaxTokenSeeds` (64) seeds, each at most `MaxTokenSeedBytes` (512) bytes; the same package gives the
same seeds in the same order. No rule names a module, a function or a format, and nothing reads the benchmark file.
A token seed is data: it is rendered into the generated seed file as a quoted Go literal like any other seed, and the
engine process never executes package code to obtain it (the extraction only parses source).

Encoder-derived seeds (`EncoderCalls`, rendered into `crbxfz_seeds_test.go` only when the package has qualifying
exported top-level functions, never for package main): the function name starts with Marshal, Encode, Write, Append or
String, takes only basic arguments (plus at most one io.Writer or *bytes.Buffer), returns []byte or string (or writes to the
writer), has no build constraint, and neither its name nor a parameter name mentions files, paths, processes, network or
secrets. The call is made inside the HARNESS process when the seed list is built (never in the engine process, which only
parses source), once per process, under `recover` and a 300 ms limit; the first time-out ends the list so at most one
abandoned goroutine is left behind. At most 8 functions, 16 kept outputs, 2048 bytes each.

Guarded by `harness.TestExtractTokensFindsWhatTheParserReactsTo`, `TestTokenSeedsComposeStructuredDeterministicBounded`,
`TestTokenSeedsAreCappedWhateverTheTokenCount`, `TestCollectSeedsAppendsTokenSeedsAfterTheOldOnes`, `TestEncoderCallsPicksBasicArgumentEncodersOnly`,
`TestEncoderCallsNeverForMainPackages`, `TestEncoderSeedsEndToEnd` (opt-in: `TestEncoderSeedsSpinningEncoderIsAbandoned`,
`CRBXFZ_SLOW_TESTS=1`, minutes). Seen to fail: extraction disabled (three token tests red); `testdata` no longer skipped
(`crashbytes` leaks into the tokens); `recover` removed from the generated helper (end-to-end target becomes seed-crash).
Limits: encoder seeds that make a target fail are not pruned by `pruneSeeds` (it removes literal lines only), the target
becomes seed-crash instead; the spin-abandon test is opt-in and was run by hand, not in the default suite; coverage gain is measured offline on the seed corpus only (`experiments/eseed2/`), not as recall; a package whose
tokens live in generated tables, non-literal constants or non-Go files yields few token seeds; a token seed can still make
a target crash or hang, which `Validate` reports as before (seed-crash), it does not prevent it.
