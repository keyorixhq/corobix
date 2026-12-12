# health: an order test does not turn the speed of the host into a verdict

`TestCopyOrderDoesNotChangeVerdicts` fuzzes, and the copy it expects to be caught is caught
only if the fuzzer climbs the harness within the time given. A miss of that copy alone (it
survived) is the only outcome that repeats with a longer time (2s up to 32s); a caught
"x == 2" copy, a leftover under testdata, or any other verdict fails at once at any time.
Proof: with the restore of the saved failing inputs in `RunWith` disabled, the test fails
("killed, want survived"); with it in place the test passes alone and under load.
