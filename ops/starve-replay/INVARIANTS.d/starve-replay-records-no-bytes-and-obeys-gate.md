# starve-replay: no input bytes or message text in the record; the gate is never bypassed; a vacuous run is not a pass

1. The record holds counts, exit codes, timings, input NAME and sha256, and per failure line only: kind, source site
   (base name:line), test name (or its hash if it is not a plain name) and a 12-hex sha256 of the message. Test
   output, compiler output and the environment are parsed and dropped. Guarded by `TestNoInputBytesInRecord`
   (red when the message is stored raw: seen failing).
2. With `--gate-cmd`, only exit 0 AND a last stdout line exactly `GATE=ALLOW` allows; every other result, a timeout
   and a mid-run deny included, stops with exit 3 and no record. There is no override flag. Guarded by `TestGate`,
   `TestGateTimeoutDenies` (`TestGate` seen failing when the comparison is disabled).
3. A copy in which the target function or subtest never ran is `vacuous`, the record is `incomplete` (exit 4) and a
   bound is never claimed from it. Guarded by `TestVacuousIsNotAPass` (seen failing when disabled).
4. Packages matching the serial patterns or markers run one copy at a time (`TestSerialForced`); P, count and total
   wall have hard caps that are refused, not clamped (`TestCapsRefused`).
5. A zero-failure bound is printed only for zero failures, from the runs actually counted (`TestBound`).
