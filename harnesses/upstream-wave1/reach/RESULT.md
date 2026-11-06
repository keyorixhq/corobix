# Reachability-weighted budget: result (2026-11-06)

Verdict against the frozen rule in `PREREG.md`: **did not pay off as a classifier (rule 1 failed); usable as a budget heuristic.**

| rule | outcome |
|---|---|
| 1. coarse agreement with hand-written registry reachability >= 80% | **fail**: 28/43 = 65% with the pre-registered mapping (record module -> all targets whose harness requires it). Post-hoc fix of the mapping to targets whose harness actually calls that module: 31/41 = 76%, still below 80% |
| 2. at least one cell differs from the written assumption | pass: 12 of 30 (harness, consumer) cells differ (list below) |
| 3. completes in < 15 min per consumer on the Mac | pass: Keyorix 43 s / 3.4 GB peak RSS, DashDiag 11 s / 1.3 GB, whole run 98 s (first, cold run: 197 s) |

Commits analysed: Keyorix `ea076b340`, DashDiag `6bd3706d7`.

## What was run, and two things fixed along the way (disclosed)

1. Run 1 (first implementation) rooted only user-declared `init` functions, so package initializers (registries, cobra trees) were missing. It gave Keyorix: 12 network / 1 file-cli / 7 linked-not-reachable / 10 not-linked, and wrongly put redis, mongo, pkcs8, SMTP as `linked-not-reachable`. Fixed by adding `main.init` and all `init` functions as roots (the PREREG already listed `init` as a root; the code did not do it). The numbers below are from the fixed run.
2. After seeing paths such as `http.transferWriter.writeBody -> redis.Client.Close` and `reflect.Value.Call -> ... -> yaml.Unmarshal`, a **refined class** was added next to the pre-registered one: ignore trivial methods (`Close`, `Error`, `String`, ...) and paths through `reflect`. This was decided after seeing results, so it is reported separately (`refined` in the JSON); the weights use it. It changes one cell (Keyorix yaml: network -> linked-not-reachable).

Class counts (refined): Keyorix 17 network / 3 linked-not-reachable / 10 not-linked; DashDiag 6 file-cli / 3 linked-not-reachable / 21 not-linked.

## Where the call graph differs from our assumptions

| harness | consumer | assumed | computed |
|---|---|---|---|
| gomail, mongoscram, redis, pkcs8 | Keyorix | file/cli | **network** (e.g. `UserHandler.createUserWithSetupLink -> DeliverSetupLink -> go-mail DialAndSend`; `DynamicSecretHandler.RevokeLease -> MongoEngine.Revoke -> ... -> pkcs8.ParsePKCS8PrivateKey`) |
| jsonschema, kinopenapi-sibling | Keyorix | file/cli | **not-linked** (test-only there) |
| digitorus-sibling | Keyorix | network | split: `pkcs7.Parse` network via `AuditHandler.writeAuditVerifyReport -> notary.VerifyReceipt`; `timestamp.Parse` **linked-not-reachable** |
| yaml | Keyorix | file/cli | linked-not-reachable (refined; the only path goes through `reflect`) |
| cellbuf | Keyorix | not-linked | linked-not-reachable |
| groupd:gotenv, jsonschema, uritemplate | DashDiag | linked-not-reachable | **file/cli** (`config.Load -> viper -> dotenv -> gotenv.StrictParse`; MCP server code) |

## Why agreement with the hand-written fields is low (the disagreements, read one by one)

- **Reachable is not attacker-controlled.** KFZ-021/027/028/029 (go-sdk, jsonschema-go, uritemplate in DashDiag): the graph reaches `Schema.Resolve` and `uritemplate.New` from `dsd mcp`, but the schema comes from Go types and the template is a constant the server registers itself. The hand-written "not reachable" means "no untrusted input gets there". Call-graph reachability is necessary, not sufficient; a data-flow/taint step would be needed.
- **Granularity.** KFZ-040 (`SignEnveloped`, test-only in Keyorix) and KFZ-003 (a specific pkcs7 function): the tool reaches other functions of the same module (`Validate`, `pkcs7.Parse`) but a record is about one function. The tool maps by module/harness symbols, not by the record's function.
- **Possibly a real disagreement to review by hand: KFZ-036 (cellbuf, DashDiag).** The hand-written field says "linked via lipgloss, not reachable"; the graph shows `dsd gcp (runGCP) -> lipgloss.Style.Render -> cellbuf.Wrap`. Whether untrusted text (cloud metadata, hostnames, process names) reaches `Render` with a width set is not checked. Not changed in the registry by this PR.
- KFZ-024/030/037: same pattern (reachable by graph, hand-written "linked/not reachable" or "no" without a stated path); each needs a look at whether input is untrusted.

## Budget effect

At a 6 h total (`budget.py --total 6h`), uniform is 12 min per target (30 targets); weighted gives 17 min to the 17 network-reachable targets, 8 min to 6 file/cli targets, 4 min to 4 linked-only targets, 3 min (floor) to the 3 kin-openapi targets that are not linked into any production binary. The shift is modest by construction (weights 4/2/1/0.25); the real use is to stop spending an overnight run on test-only or unreachable libraries.

## Limits (as declared, plus what we saw)

- RTA over-approximates through interface methods and reflect (hence the refinement) and under-approximates for reflect-registered code; `linked-not-reachable` means "not found".
- Network vs cli is a root-signature heuristic (net/http, gin, gRPC pb signatures, cobra); real deployment exposure is not modelled. Outbound clients (redis, mongo, SMTP) are classed by who calls them, not by who controls the peer.
- Symbols come from the pinned harness, the graph from the consumer's own versions.
- Registry fields are free text; `parse_hand` handles the common forms only (43 of the cells parsed).
- Nothing was written to the registry; `reachability.json` is a generated index.
