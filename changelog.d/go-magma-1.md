### Documentation

- `experiments/go-magma/` holds a private, Magma-style ground-truth manifest of fixed Go defects for comparing fuzzers and harness generators. It has selection rules (committed first), seed identifiers, a builder that resolves vulnerable parents, licences, reach markers and compile-only builds, `pin.sh` and `verify_manifest.py`, a protocol skeleton linked to the rediscover-own protocol, and a licensing and publication note. It stores identifiers only. No harness or fuzz campaign was run.
