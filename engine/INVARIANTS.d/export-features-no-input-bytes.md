# export-features never writes input bytes

`features.Set.Write` writes nothing unless every field has its fixed shape and is at most `features.MaxField`
bytes, and `features.CheckOutput` finds no input in the free-form columns (oracle, target, defect_id).
A new column that carries text from outside must be added to `Row.check` and `Row.freeValues`.

Guarded by `features/guard_test.go` and `cmd/crbx-fz/export_test.go`.
Limits of the search: see the comment on `CheckOutput`.
