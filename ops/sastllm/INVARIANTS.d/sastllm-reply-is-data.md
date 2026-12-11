# sastllm: the model's reply is data, a bad reply is never a drop

`ops/sastllm` runs the model only as an external command, started directly (no shell, the prompt on stdin, the
reply on stdout), with an allow-listed environment (PATH, LANG, and HOME/TMPDIR set to an empty directory under
the output: no key, no proxy), a timeout and a reply size cap. The engine has no model client, key or network;
`ops/sastllm` imports only `engine/sast` (finding format, line-overlap rule).

A reply is decoded as JSON and nothing else (never executed, never put into a command or a path). It must be
one object `{"verdict","reason","data_path"}` with no unknown field and no trailing data, a verdict in
keep|drop|unsure, and every data_path step a module-relative file whose real path (symlinks resolved) is a
regular file inside the module, on a line that exists. Anything else, and a failed, timed-out or oversized
model command, makes the finding `unsure` with the reason recorded; it is never `drop`. A `drop` is moved to
`dropped.json` and kept with its audit record, never deleted. The candidates file given as input is only read;
the output directory must be new. Prompts hold source lines of the module, never crash input bytes.

Guarded by `TestInvalidReplyIsUnsureNotDrop`, `TestCommandFailuresAreUnsure`,
`TestDataPathOutsideModuleRejected`, `TestOriginalFindingsFileNeverModified`, `TestEnvironmentIsAllowListed`;
each was seen to fail against a mutated implementation (reply error mapped to drop; locality and containment
checks removed; line check removed).
Limits: `unlabelled` in `eval` is not `false positive`; a `drop` the model justified well is still only a model
opinion. The allow-list does not isolate the network or the file system of the model command (it is the
operator's own command); the caller-by-name search is syntactic and also lists same-named methods of other types.

With `--passes N` (several model calls per finding) a `drop` additionally needs every pass to be a valid drop; a rejected or
different reply in any pass leaves the finding in `findings.json` (keep or unsure).
