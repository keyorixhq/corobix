# sastllm: `--model-env` passes named variables only, never credentials, never recorded values

The model command's environment stays the allow-list (PATH, LANG, HOME/TMPDIR = empty directory). `--model-env NAME`
(repeatable) adds named variables from the caller's environment, under these rules (`Model.SetEnv`, checked in
`cmdRun` before any output is created):

1. A name must match `^[A-Z][A-Z0-9_]*$`.
2. A hard deny-list is refused even when asked: a name containing KEY, TOKEN, SECRET, PASSWORD, PASSWD or
   CREDENTIAL, or starting with AWS_, GITHUB_, GH_, ANTHROPIC_, OPENAI_, SSH_, DYLD_, and LD_PRELOAD,
   LD_LIBRARY_PATH. HOME, TMPDIR, LANG and PATH are the runner's own and also refused.
3. Values are never written to audit records or the summary; the audit record has only `env_names`.
4. A name not set in the caller's environment is an error, not an empty value.
5. The model's reply stays data (see sastllm-reply-is-data.md): a passed variable changes nothing about reply
   parsing; a bad reply is still `unsure`, never `drop`.

Guarded by `TestModelEnvNamePattern`, `TestModelEnvEmptyNameRefused`, `TestModelEnvDenyList`,
`TestModelEnvReservedRefused`, `TestModelEnvValueNotInAuditRecord`, `TestModelEnvUnsetIsError`,
`TestModelEnvArrivesAndUnlistedDoesNot`, `TestModelEnvReplyStaysData`, `TestModelEnvCLI`. Each rule's check was
seen to fail with that rule removed (pattern, deny-list, reserved, unset check, values recorded, values not passed,
whole environment passed).
Limits: the deny-list is by name; a harmless-looking name can still hold a secret value, and an allowed variable's
value is visible to the model command (the operator's own command). The reply echoing a value is the model's own
output and is recorded as the reply is.
