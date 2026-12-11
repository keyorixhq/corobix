# Oracle-health entries are only read

`entries.Parse` / `LoadDir` / `Entry.Defect` and `crbx-fz entries` never write in the entries directory and
never run or apply anything an entry names (`CMD`, `REPLAY_GEN`, a patch). A warning or error names the file,
the line and the rule, and never repeats the content of a line (neither key nor value).

Guarded by `entries.TestLoadNeverWrites` and `entries.TestDiagnosticsDoNotRepeatContent`.
Limits: the listing prints entry ids (file names); the loaded `Entry` holds the values as written; patch
contents are not read or checked; the tests see writes and commands that would leave a trace in the entries
directory, not elsewhere.
