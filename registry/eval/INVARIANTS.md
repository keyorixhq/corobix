# registry/eval invariants

See INVARIANTS.d/. In short: a model input is built only from `triage_gt.model_input` (id, input hash, snapshot) and
the validator rejects any snapshot with a post-creation field; the split is a pure function of the record id; the
frozen part is scored once per prompt version; UNK and weak-label cases are never mixed into the scored numbers; a
rate is never printed without k/n and an exact interval.
