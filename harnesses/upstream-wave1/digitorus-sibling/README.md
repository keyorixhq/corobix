# digitorus-sibling (sibling-entry-point differential, pair 1)

Targets: `FuzzPKCS7VerifyRoutes`, `FuzzTimestampParseRoutes`. Route pairs and
oracles are described at the top of `sibling_fuzz_test.go`.

- Calibration: `go test .` runs the control (real routes agree on seeds) and the
  planted-defect tests (each planted route must be flagged, controls must not).
- Known difference: BER outer header, `Parse` accepts / `ParseResponse` rejects;
  waived narrowly, canary `TestKnownSibling1Canary`. `WAVE1_NO_WAIVERS=1` turns
  the waiver off.
- On a disagreement the failure message carries the oracle name and lengths only.
  Failing inputs go to `crashers/upstream-wave1/` via `run-wave.sh` (private repo).
