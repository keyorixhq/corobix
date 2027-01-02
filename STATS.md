# Findings

*Generated from our findings registry by `registry/gen_public_stats.py`; don't hand-edit. Last regenerated 2 January 2027.*

As of 2 January 2027, our testing of open-source Go libraries, mostly fuzzing with this runner, has produced **132 findings**.

**What is counted:** a finding counts when we reproduced it, rated it low or higher, and it is in third-party code; defects in our own products are excluded. Duplicates, mistakes in our own test oracles and findings we could not rate are not counted.

**Disclosure:** security problems go to the maintainer privately or, mostly where the project has no private reporting on GitHub, to its public issue tracker. Ordinary defects go to the public issue tracker. A library is named here once the advisory, the issue or the fix is public, whether or not a fix is released. We withhold reproduction details and affected-version ranges for findings that are still under disclosure.

## By severity

| Severity | Count |
|---|---|
| High | 11 |
| Moderate | 44 |
| Low | 77 |

## By category

| Category | Count |
|---|---|
| Crashes & panics | 49 |
| Resource exhaustion / DoS | 40 |
| Differential / logic / contract mismatches | 40 |
| Injection / info-leak | 3 |

## Libraries with public findings

| Module | Public findings |
|---|---|
| `github.com/Azure/azure-sdk-for-go/sdk/azcore` | 1 |
| `github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/internal` | 1 |
| `github.com/boombuler/barcode` | 1 |
| `github.com/charmbracelet/x/ansi` | 1 |
| `github.com/charmbracelet/x/cellbuf` | 4 |
| `github.com/ClickHouse/clickhouse-go/v2` | 1 |
| `github.com/crewjam/saml` | 3 |
| `github.com/cristalhq/jwt/v5` | 2 |
| `github.com/digitorus/pkcs7` | 3 |
| `github.com/fullsailor/pkcs7` | 2 |
| `github.com/go-jose/go-jose/v4` | 1 |
| `github.com/go-sql-driver/mysql` | 2 |
| `github.com/golang-jwt/jwt/v5` | 2 |
| `github.com/google/go-tpm` | 2 |
| `github.com/hashicorp/hcl` | 2 |
| `github.com/hashicorp/hcl/v2` | 2 |
| `github.com/hirochachacha/go-smb2` | 7 |
| `github.com/IBM/sarama` | 1 |
| `github.com/jackc/pgx/v5` | 3 |
| `github.com/jcmturner/gokrb5/v8` | 16 |
| `github.com/jcmturner/rpc/v2` | 1 |
| `github.com/miekg/dns` | 1 |
| `github.com/modelcontextprotocol/go-sdk` | 1 |
| `github.com/oapi-codegen/runtime` | 1 |
| `github.com/pierrec/lz4/v4` | 1 |
| `github.com/pquerna/otp` | 5 |
| `github.com/prometheus-community/pro-bing` | 1 |
| `github.com/ProtonMail/go-crypto` | 2 |
| `github.com/redis/go-redis/v9` | 5 |
| `github.com/russellhaering/goxmldsig` | 3 |
| `github.com/santhosh-tekuri/jsonschema/v6` | 1 |
| `github.com/sassoftware/relic/v8` | 4 |
| `github.com/spf13/viper` | 1 |
| `github.com/subosito/gotenv` | 3 |
| `github.com/veraison/go-cose` | 1 |
| `github.com/wneessen/go-mail` | 1 |
| `github.com/yosida95/uritemplate/v3` | 3 |
| `go.mongodb.org/mongo-driver/v2` | 1 |
| `go.yaml.in/yaml/v4` | 1 |
| `gopkg.in/yaml.v3` | 1 |
| `std/mime/quotedprintable` | 1 |

36 more findings are not public yet. They are counted above and not listed here, also where the library is named for another finding.

## Published advisories

- **github.com/crewjam/saml** — crewjam/saml v0.5.1: nil-pointer panic in validateAssertion (missing Subject/Conditions) — [GHSA-mvp6-372g-vf8r](https://github.com/crewjam/saml/security/advisories/GHSA-mvp6-372g-vf8r)
- **github.com/digitorus/pkcs7** — digitorus/pkcs7 Defect 1: BER memory-exhaustion DoS — [GHSA-3xqc-rpq8-wgp9](https://github.com/digitorus/pkcs7/security/advisories/GHSA-3xqc-rpq8-wgp9)
- **github.com/digitorus/pkcs7** — digitorus/pkcs7 Defect 2: BER out-of-bounds panic — [GHSA-73j8-gqc5-c98v](https://github.com/digitorus/pkcs7/security/advisories/GHSA-73j8-gqc5-c98v)
- **github.com/digitorus/pkcs7** — digitorus/pkcs7 CBC unpad: panic on oversized pad length, pad length 0 accepted, padding oracle — [GHSA-cj86-7jch-72f4](https://github.com/digitorus/pkcs7/security/advisories/GHSA-cj86-7jch-72f4)
- **github.com/jackc/pgx/v5** — jackc/pgx v5: Rows.Values() panics when DataRow has fewer values than RowDescription — [GHSA-w9rp-vfrh-q8vv](https://github.com/jackc/pgx/security/advisories/GHSA-w9rp-vfrh-q8vv)
- **github.com/russellhaering/goxmldsig** — goxmldsig C14N 1.0 (Rec and WithComments): an ancestor's namespace/xml: declaration overrides the element's own when canonicalizing a non-root element — [GHSA-vvjv-622w-85cq](https://github.com/russellhaering/goxmldsig/security/advisories/GHSA-vvjv-622w-85cq)

