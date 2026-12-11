# sast invariants

See ../INVARIANTS.d/sast-findings-are-data.md. In short: a SARIF file is only parsed, nothing in it is
run or expanded; findings carry no source bytes; paths are module-relative or the file is refused;
a scanner runs only through `Run`, which the CLI calls only with `--run`.
