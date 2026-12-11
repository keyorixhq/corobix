# The target list is only read

`fuzzconf.ParseTargets` / `ReadTargets` / `ApplyBudget` / `Targets` and `crbx-fz targets` never write the
target list or the budget file and never run or expand anything from them. A warning or error names the
line and never repeats the content of a line.

Guarded by `fuzzconf.TestTargetsDiagnosticsDoNotRepeatContent` and `cmd/crbx-fz.TestTargetsConfIsOnlyRead`.
Limits: the guard covers the diagnostics; the listing itself prints the values as written.
