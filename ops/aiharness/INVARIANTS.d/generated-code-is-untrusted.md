# Generated code is untrusted: compile-only unless `--isolated`

A file written by the model command is data until the isolated zone runs it. The tool
runs nothing of it in its own process; after the compile step (`go test -c`, which
builds and does not start the binary) every stage starts the generated code inside a
subprocess on a throwaway copy of the module, and only with `--isolated`, with an
allow-listed environment, `GOPROXY=off`, a process group, a timeout and a kill. The
text check (imports of os/exec, net, syscall, unsafe, plugin, C; paths outside the
copy) is not a boundary, the isolated zone is.

Guarded by `TestWithoutIsolatedOnlyTheCompileStepRuns` (red when the gate is removed:
the stages after compile run and fail on the missing crbx-fz), `TestCheckSafety`,
`TestUnsafeReplyIsRejectedAndNotBuilt`, `TestModelEnvAllowList`.
Limits: nothing isolates the network or the file system; the isolated zone does.
