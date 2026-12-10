# Template catalog applicability (measured: script over the non-trivial uncovered functions)

## By library, all scopes

| | template | residue | unclear | total |
|---|---|---|---|---|
| pkcs7 | 0 | 3 | 0 | 3 |
| jwt-v5 | 30 | 6 | 0 | 36 |
| btree | 44 | 0 | 0 | 44 |
| go-toml-v2 | 34 | 13 | 2 | 49 |
| **all** | **108** | **22** | **2** | **132** |

## By library, public packages only

| | template | residue | unclear | total |
|---|---|---|---|---|
| pkcs7 | 0 | 3 | 0 | 3 |
| jwt-v5 | 30 | 5 | 0 | 35 |
| btree | 44 | 0 | 0 | 44 |
| go-toml-v2 | 27 | 2 | 2 | 31 |
| **all** | **101** | **10** | **2** | **113** |

## By primary reason (harness-gap code), all scopes

| | template | residue | unclear | total |
|---|---|---|---|---|
| cgo | 0 | 0 | 0 | 0 |
| generic-type-param | 24 | 3 | 0 | 27 |
| func-valued-param | 11 | 5 | 0 | 16 |
| context-or-time | 4 | 1 | 0 | 5 |
| interface-param | 8 | 11 | 0 | 19 |
| io-reader-writer-state | 0 | 0 | 0 | 0 |
| unexported-or-opaque-struct | 13 | 2 | 0 | 15 |
| needs-constructor-or-setup | 48 | 0 | 2 | 50 |
| **all** | **108** | **22** | **2** | **132** |

## By primary reason, public packages only

| | template | residue | unclear | total |
|---|---|---|---|---|
| cgo | 0 | 0 | 0 | 0 |
| generic-type-param | 24 | 0 | 0 | 24 |
| func-valued-param | 11 | 4 | 0 | 15 |
| context-or-time | 4 | 1 | 0 | 5 |
| interface-param | 8 | 3 | 0 | 11 |
| io-reader-writer-state | 0 | 0 | 0 | 0 |
| unexported-or-opaque-struct | 7 | 2 | 0 | 9 |
| needs-constructor-or-setup | 47 | 0 | 2 | 49 |
| **all** | **101** | **10** | **2** | **113** |

## By scope

| | template | residue | unclear | total |
|---|---|---|---|---|
| public | 101 | 10 | 2 | 113 |
| internal | 7 | 11 | 0 | 18 |
| test-support | 0 | 1 | 0 | 1 |
| **all** | **108** | **22** | **2** | **132** |

## Primary template of the functions with verdict `template`

| template | all | public only |
|---|---|---|
| GENERIC | 24 | 24 |
| CALLBACK | 11 | 11 |
| TIME | 4 | 4 |
| IFACE | 8 | 8 |
| STDLIB | 5 | 5 |
| CHAIN | 45 | 38 |
| LITERAL | 11 | 11 |

## Why not (residue and unclear), by failure code

| code | all | public only |
|---|---|---|
| R-any | 6 | 3 |
| R-foreign-any | 0 | 0 |
| R-foreign | 12 | 3 |
| R-callback-any | 4 | 4 |
| R-comparator | 0 | 0 |
| R-no-impl | 0 | 0 |
| R-generic | 0 | 0 |
| R-other | 0 | 0 |
| U-zero-value | 2 | 2 |

## Which template verdicts rest on a convention (sensitivity)

| rule | all | public only |
|---|---|---|
| verdict template | 108 | 101 |
| template, firm (no convention below is needed) | 77 | 77 |
| template, conditional (needs at least one convention below) | 31 | 24 |
| template that uses the json-decoded `any` filler (map[string]any, []any) | 9 | 9 |
| template that turns non-template if that filler is switched off | 6 | 6 |
| template that assumes a zero value plus an init method | 22 | 15 |
| template through a producer method that needs earlier calls (state-dependent) | 16 | 9 |
| template with no parameter of its own (all variation is in the receiver) | 44 | 43 |
| ... of which the receiver is built by a chain (little for a fuzzer to vary: weak harness) | 32 | 31 |

## Check against the hand verdicts of AI-HARNESS-1

| function | hand | script | agree | script reason or recipe |
|---|---|---|---|---|
| jwt.Parser.ParseWithClaims | R | R | yes | parameter 3 keyFunc: callback result of type any: concrete type known only from docs |
| jwt.Validator.Validate | T | T | yes | receiver: ctor NewValidator; args: jwt.Claims impl MapClaims|RegisteredClaims (2 usable) |
| jwt.Token.SignedString | R | R | yes | parameter 1 key: any: dynamic type known only from docs |
| jwt.WithTimeFunc | T | T | yes | args: recorder callback |
| jwt.NewNumericDate | T | T | yes | args: time from seed (Time) |
| pkcs7.PKCS7.Decrypt | R | R | yes | parameter 1 cert: struct x509.Certificate of another package has no registered builder |
| pkcs7.PKCS7.VerifyWithChainAtTime | R | R | yes | parameter 1 truststore: struct x509.CertPool of another package has no registered builder |
| btree.BTreeG.ReplaceOrInsert | T | T | yes | instantiate with int; receiver: ctor NewOrderedG; args: seed int |
| btree.BTree.Ascend | T | T | yes | receiver: ctor New; args: recorder callback |
| unstable.Parser.Reset | T | T | yes | receiver: zero value, then init method Reset; args: slice of seed byte |
| unstable.Parser.Expression | T | T | yes | receiver: zero value, then init method Reset |
| unstable.Parser.NextExpression | T | T | yes | receiver: zero value, then init method Reset |
| toml.Encoder.Encode | R | R | yes | parameter 1 v: any: dynamic type known only from docs |

Agreement: 13 of 13.
