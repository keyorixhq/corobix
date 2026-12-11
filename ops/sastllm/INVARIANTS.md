# sastllm invariants

See ../../INVARIANTS.d/sastllm-reply-is-data.md. In short: the model is an external command with an allow-listed
environment; its reply is parsed as strict JSON and checked against the module; a bad reply is `unsure`, never
`drop`; drops are kept in `dropped.json`; the input candidates file is never modified.
