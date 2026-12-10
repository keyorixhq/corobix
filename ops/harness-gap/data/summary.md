## Counts

| library | exported | excluded (unexported receiver type) | in scope | covered by discover | not covered | covered of in scope |
|---|---|---|---|---|---|---|
| pkcs7 | 37 | 10 | 27 | 22 | 5 | 81% |
| jwt-v5 | 88 | 5 | 83 | 32 | 51 | 39% |
| btree | 47 | 0 | 47 | 0 | 47 | 0% |
| go-toml-v2 | 88 | 7 | 81 | 13 | 68 | 16% |
| **all** | 260 | 22 | 238 | 67 | 171 | 28% |

## Counts, public packages only (internal/ and test-support packages left out)

| library | exported | excluded (unexported receiver type) | in scope | covered by discover | not covered | covered of in scope |
|---|---|---|---|---|---|---|
| pkcs7 | 37 | 10 | 27 | 22 | 5 | 81% |
| jwt-v5 | 83 | 5 | 78 | 28 | 50 | 36% |
| btree | 47 | 0 | 47 | 0 | 47 | 0% |
| go-toml-v2 | 61 | 6 | 55 | 12 | 43 | 22% |
| **all** | 228 | 21 | 207 | 62 | 145 | 30% |

## Primary reason (one code per function, first that applies in the order of the columns)

| library | cgo | generic-type-param | func-valued-param | context-or-time | interface-param | io-reader-writer-state | unexported-or-opaque-struct | needs-constructor-or-setup | other | total |
|---|---|---|---|---|---|---|---|---|---|---|
| pkcs7 | 0 | 0 | 0 | 1 | 0 | 0 | 2 | 0 | 2 | 5 |
| jwt-v5 | 0 | 0 | 7 | 2 | 5 | 0 | 6 | 16 | 15 | 51 |
| btree | 0 | 24 | 8 | 0 | 5 | 0 | 1 | 6 | 3 | 47 |
| go-toml-v2 | 0 | 3 | 1 | 2 | 9 | 0 | 6 | 28 | 19 | 68 |
| **all** | 0 | 27 | 16 | 5 | 19 | 0 | 15 | 50 | 39 | 171 |

## Any reason (a function can have several; columns do not add up to the total)

| library | cgo | generic-type-param | func-valued-param | context-or-time | interface-param | io-reader-writer-state | unexported-or-opaque-struct | needs-constructor-or-setup | other |
|---|---|---|---|---|---|---|---|---|---|
| pkcs7 | 0 | 0 | 0 | 1 | 0 | 0 | 3 | 0 | 2 |
| jwt-v5 | 0 | 0 | 7 | 2 | 8 | 0 | 8 | 19 | 15 |
| btree | 0 | 24 | 8 | 0 | 11 | 0 | 1 | 6 | 3 |
| go-toml-v2 | 0 | 3 | 1 | 2 | 13 | 0 | 7 | 28 | 19 |
| **all** | 0 | 27 | 16 | 5 | 32 | 0 | 19 | 53 | 39 |

## What `other` consists of

| library | accessor-no-input | scalar-only-or-no-input | slice-of-non-byte |
|---|---|---|---|
| pkcs7 | 1 | 1 | 0 |
| jwt-v5 | 4 | 11 | 0 |
| btree | 1 | 2 | 0 |
| go-toml-v2 | 14 | 2 | 3 |
