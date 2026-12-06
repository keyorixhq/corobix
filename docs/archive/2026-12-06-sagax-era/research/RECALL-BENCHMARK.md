# Sagax recall benchmark: verified fixed bugs in public Go libraries

Built 2026-11-06 from public sources only (GitHub Advisory Database via the REST API, vuln.go.dev, the fixing commits on GitHub). Nothing here comes from our private corpus or registry.

## Method and what 'verified' means
- Candidates were taken from GitHub advisories for the Go ecosystem filtered by CWE (674, 835, 125, 129, 476, 121, 248, 617, 1284, 191, 400, 20, 770...) plus the four IDs named in the design doc.
- `verified` = (1) the GitHub advisory exists and names the module and a first patched version, (2) a vuln.go.dev entry exists (or is noted as missing), (3) a fix reference exists. For 18 of 20 entries the fix commit was fetched from GitHub and its title is quoted; for B07 and B09 the fix is a Go CL listed by the vuln DB and was not fetched (marked in the row).
- `vulnerable_version` is the last release tag before the first patched version (listed with `go list -m -versions`), or the parent commit of the fixing commit where the fix is a pseudo-version or no earlier tag exists. Whether the bug actually reproduces at that ref was NOT run here: that is the benchmark's job.
- Reachability from fuzzing (`harness_reachable`) is my judgement from the advisory text, the vuln DB symbols and the patch; it is a hypothesis, not a result.

## Summary table

| ID | Module | Advisory | Vulnerable -> fixed | Class | Entry point | Fuzz-reachable |
|---|---|---|---|---|---|---|
| B01 | `gopkg.in/yaml.v3` | CVE-2022-28948 | v3.0.0 -> v3.0.1 | panic | `yaml.Unmarshal([]byte, &any)` | yes |
| B02 | `gopkg.in/yaml.v2` | CVE-2022-3064 | v2.2.3 -> v2.2.4 | cpu-or-memory (resource exhaustion) | `yaml.Unmarshal / Decoder.Decode ([]byte)` | unsure |
| B03 | `github.com/go-jose/go-jose/v4` | CVE-2025-27144 | v4.0.4 -> v4.0.5 | memory (amplification) | `jose.ParseSignedCompact / ParseEncryptedCompact / ParseEncrypted (string)` | unsure |
| B04 | `golang.org/x/crypto/ssh` | CVE-2020-9283 | commit 1ad67e1f0e -> v0.0.0-20200220183623-bac4c82f6975 | panic | `ssh.ParsePublicKey (parseED25519) then PublicKey.Verify(data, *Signature)` | yes, but only with a parse-then-use harness |
| B05 | `google.golang.org/protobuf` | CVE-2024-24786 | v1.32.0 -> v1.33.0 | hang (infinite loop) | `protojson.Unmarshal / UnmarshalOptions.Unmarshal ([]byte, proto.Message)` | yes, with a configuration choice |
| B06 | `golang.org/x/text` | CVE-2020-14040 | v0.3.2 -> v0.3.3 | hang (infinite loop) | `encoding/unicode utf16Decoder.Transform via transform.String/Bytes with a decoder built with UseBOM or ExpectBOM` | yes |
| B07 | `golang.org/x/text` | CVE-2021-38561 | v0.3.6 -> v0.3.7 | panic (out-of-bounds read) | `language.ParseAcceptLanguage / language.Parse / MatchStrings (string)` | yes |
| B08 | `golang.org/x/net/html` | CVE-2021-33194 | commit 4163338589 -> v0.0.0-20210520170846-37e1c6afe023 | hang (infinite loop) | `html.Parse / ParseFragment / ParseFragmentWithOptions (io.Reader / context node)` | yes |
| B09 | `golang.org/x/image/tiff` | CVE-2024-24792 | v0.17.0 -> v0.18.0 | panic | `tiff.Decode (io.Reader)` | yes |
| B10 | `github.com/ulikunitz/xz` | CVE-2021-29482 | v0.5.7 -> v0.5.8 | hang (infinite loop) | `xz.NewReader(...).Read (readUvarint in the container reader)` | yes |
| B11 | `github.com/tidwall/gjson` | CVE-2020-36067 | v1.6.5 -> v1.6.6 | panic (slice bounds out of range) | `gjson.Get(json, path) / GetMany / Result.ForEach` | yes |
| B12 | `github.com/buger/jsonparser` | CVE-2020-35381 | v1.1.0 -> v1.1.1 | panic (out-of-bounds read) | `jsonparser.Get / ArrayEach / EachKey / Delete (data []byte, keys ...string)` | yes |
| B13 | `github.com/buger/jsonparser` | CVE-2020-10675 | commit 1a29609e09 -> v1.0.0 | hang (infinite loop) | `jsonparser.Delete (findKeyStart)` | yes |
| B14 | `github.com/gomarkdown/markdown` | CVE-2024-44337 | commit afa4a469d4 -> v0.0.0-20240729212818-a2a9c4f76ef5 | hang (infinite loop) | `markdown.ToHTML / Parser.Parse (paragraph in parser/block.go)` | yes, with a configuration choice |
| B15 | `github.com/gomarkdown/markdown` | CVE-2023-42821 | commit 7478c230c7 -> v0.0.0-20230922105210-14b16010c2ee | panic (out-of-bounds read) | `Parser.Inline -> citation (citation.go) with parser.Mmark extension` | yes, with a configuration choice |
| B16 | `github.com/dhowden/tag` | CVE-2020-29242 | commit 6b18201aa5 -> v0.0.0-20201120070457-d52dcb253c63 | panic (index out of range) | `tag.ReadFrom(io.ReadSeeker) (ReadID3v2Tags, ReadAtoms, ReadDSFTags, readPICFrame)` | yes |
| B17 | `github.com/graphql-go/graphql` | CVE-2022-37315 | v0.8.0 -> v0.8.1 | stack overflow / infinite recursion | `parser.Parse (type definition parser)` | yes |
| B18 | `github.com/go-git/go-git/v5` | CVE-2026-33762 | v5.17.0 -> v5.17.1 | panic (slice out of bounds) | `plumbing/format/index Decoder.Decode (index v4 entries)` | yes |
| B19 | `github.com/antchfx/xpath` | CVE-2026-32287 | v1.3.5 -> v1.3.6 | hang (infinite loop, 100% CPU) | `xpath.Compile(expr) then Expr.Evaluate / NodeIterator.MoveNext (logicalQuery.Select)` | yes |
| B20 | `github.com/go-jose/go-jose/v4` | CVE-2026-116586 | v4.1.4 -> v4.1.5 | stack overflow (fatal) | `JSON parsing in jose.ParseSigned / ParseEncrypted (internal json decoder)` | unsure |

Counts: 20 entries, all `verified` on the criteria above, 0 `unverified` in the table. Harness reachability: 17 yes (some with conditions), 3 unsure.

## Entries

### B01 gopkg.in/yaml.v3: CVE-2022-28948
- **Advisory IDs:** CVE-2022-28948, GHSA-hp87-p4gw-j4gq, GO-2022-0603
- **Vulnerable:** v3.0.0; **first fixed:** v3.0.1
- **Entry point / input:** `yaml.Unmarshal([]byte, &any)`; bytes (YAML document)
- **Class:** panic
- **What:** Unmarshal panics on certain invalid input (GHSA text: 'can cause a program to panic when attempting to deserialize invalid input').
- **Fix:** https://github.com/go-yaml/yaml/commit/f6f7691b1fdeb513f56608cd2c32c51f8194bf51 ("The Billion Dollar Mistake"); also https://github.com/go-yaml/yaml/commit/8f96da9f5d5eff988554c1aae1784627c4bf6754 ("Explicitly check the parser for errors on peek", the pseudo-version named by GO-2022-0603)
- **Fuzz-reachable:** yes. one []byte into yaml.Unmarshal; plain panic oracle.
- **Note:** Smoke benchmark. Two fix commits are linked by the advisory; the exact input shape is not in the advisory text (not verified here).
- **Evidence:** https://github.com/advisories/GHSA-hp87-p4gw-j4gq; https://pkg.go.dev/vuln/GO-2022-0603; https://github.com/go-yaml/yaml/issues/665; https://github.com/go-yaml/yaml/issues/666

### B02 gopkg.in/yaml.v2: CVE-2022-3064
- **Advisory IDs:** CVE-2022-3064, GHSA-6q6q-88xp-6f2r, GO-2022-0956
- **Vulnerable:** v2.2.3; **first fixed:** v2.2.4
- **Entry point / input:** `yaml.Unmarshal / Decoder.Decode ([]byte)`; bytes (YAML document)
- **Class:** cpu-or-memory (resource exhaustion)
- **What:** Malicious or large YAML documents can consume excessive CPU or memory; GO-2022-0956 lists yaml_parser_increase_flow_level among affected symbols.
- **Fix:** https://github.com/go-yaml/yaml/commit/f221b8435cfb71e54062f6c6e99e9ade30b124d5 ("Improve heuristics preventing CPU/memory abuse (#515)", 2019-10-02)
- **Fuzz-reachable:** unsure. reachable from one []byte, but the symptom is resource use: needs a time/alloc-cost oracle, a plain panic oracle will not see it.
- **Note:** CVE assigned in 2022 for a fix released in 2019 (v2.2.4).
- **Evidence:** https://github.com/advisories/GHSA-6q6q-88xp-6f2r; https://pkg.go.dev/vuln/GO-2022-0956; https://github.com/go-yaml/yaml/releases/tag/v2.2.4

### B03 github.com/go-jose/go-jose/v4: CVE-2025-27144
- **Advisory IDs:** CVE-2025-27144, GHSA-c6gw-w398-hv78, GO-2025-3485
- **Vulnerable:** v4.0.4; **first fixed:** v4.0.5
- **Entry point / input:** `jose.ParseSignedCompact / ParseEncryptedCompact / ParseEncrypted (string)`; string (compact JWS/JWE token)
- **Class:** memory (amplification)
- **What:** strings.Split(token, ".") on a token with a very large number of '.' characters allocates excessively.
- **Fix:** https://github.com/go-jose/go-jose/commit/99b346cec4e86d102284642c5dcbe9bb0cacfc22 ("Don't allow unbounded amounts of splits (#167)"); also fixed in v3.0.4 (v3 line)
- **Fuzz-reachable:** unsure. one string into ParseSignedCompact, but detection needs an allocation-amplification (cost) oracle: no crash at fuzz-size inputs.
- **Note:** Good test for cost oracles (alloc bytes per input byte).
- **Evidence:** https://github.com/advisories/GHSA-c6gw-w398-hv78; https://pkg.go.dev/vuln/GO-2025-3485; https://github.com/go-jose/go-jose/releases/tag/v4.0.5; https://github.com/golang/go/issues/71490

### B04 golang.org/x/crypto/ssh: CVE-2020-9283
- **Advisory IDs:** CVE-2020-9283, GHSA-ffhg-7mh4-33c4, GO-2020-0012
- **Vulnerable:** parent of fix commit: 1ad67e1f0ef495d4014b6ffd8f2cf80f91fffbce (module golang.org/x/crypto, pseudo-version before v0.0.0-20200220183623-bac4c82f6975); **first fixed:** v0.0.0-20200220183623-bac4c82f6975
- **Entry point / input:** `ssh.ParsePublicKey (parseED25519) then PublicKey.Verify(data, *Signature)`; bytes (SSH wire-format public key) plus a signature
- **Class:** panic
- **What:** An Ed25519 public key with the wrong length is accepted by the parser; ed25519.Verify then panics during signature verification. The patch adds a size check in parseED25519 and in ed25519PublicKey.Verify.
- **Fix:** https://github.com/golang/crypto/commit/bac4c82f69751a6dd76e702d54b3ceb88adab236 ("ssh: return an error for malformed ed25519 public keys rather than panic")
- **Fuzz-reachable:** yes, but only with a parse-then-use harness. a parse-only harness never panics (the parser accepted the key). The panic is in Verify on the parsed key, so the harness must call methods on the result (Verify with a dummy Signature).
- **Note:** Key lesson for Sagax: harness generation must exercise returned values, not just the constructor/parser. vuln DB lists CertChecker.* / Certificate.Verify as the affected symbols; the actual panic site comes from the patch.
- **Evidence:** https://github.com/advisories/GHSA-ffhg-7mh4-33c4; https://pkg.go.dev/vuln/GO-2020-0012; https://github.com/golang/crypto/commit/bac4c82f69751a6dd76e702d54b3ceb88adab236

### B05 google.golang.org/protobuf: CVE-2024-24786
- **Advisory IDs:** CVE-2024-24786, GHSA-8r3f-844c-mc37, GO-2024-2611
- **Vulnerable:** v1.32.0; **first fixed:** v1.33.0
- **Entry point / input:** `protojson.Unmarshal / UnmarshalOptions.Unmarshal ([]byte, proto.Message)`; bytes (JSON) into a message type
- **Class:** hang (infinite loop)
- **What:** protojson.Unmarshal can loop forever on certain invalid JSON when the target message contains a google.protobuf.Any or UnmarshalOptions.DiscardUnknown is set.
- **Fix:** https://github.com/protocolbuffers/protobuf-go/commit/f01a588e5810b90996452eec4a28f22a0afae023 ("encoding/protojson, internal/encoding/json: handle missing object values")
- **Fuzz-reachable:** yes, with a configuration choice. needs a message type and DiscardUnknown=true (or an Any field): a generator must pick these; a hang oracle (timeout) is required.
- **Note:** Tests option-aware harness generation (DiscardUnknown) and the timeout oracle.
- **Evidence:** https://github.com/advisories/GHSA-8r3f-844c-mc37; https://pkg.go.dev/vuln/GO-2024-2611; https://github.com/protocolbuffers/protobuf-go/releases/tag/v1.33.0

### B06 golang.org/x/text: CVE-2020-14040
- **Advisory IDs:** CVE-2020-14040, GHSA-5rcv-m4m3-hfh7, GO-2020-0015
- **Vulnerable:** v0.3.2; **first fixed:** v0.3.3
- **Entry point / input:** `encoding/unicode utf16Decoder.Transform via transform.String/Bytes with a decoder built with UseBOM or ExpectBOM`; bytes
- **Class:** hang (infinite loop)
- **What:** A single byte given to a UTF-16 decoder created with UseBOM or ExpectBOM makes the decoder loop forever.
- **Fix:** https://github.com/golang/text/commit/23ae387dee1f90d29a23c0e87ee0b46038fbed0e ("encoding/unicode: correctly handle single-byte UTF-16 inputs (and harden transform)")
- **Fuzz-reachable:** yes. needs a decoder constructed with the right BOM policy then transform.Bytes(decoder, input); hang oracle (timeout).
- **Note:** Trigger is tiny (one byte): good easy hang benchmark, but requires constructing the decoder with options.
- **Evidence:** https://github.com/advisories/GHSA-5rcv-m4m3-hfh7; https://pkg.go.dev/vuln/GO-2020-0015; https://github.com/golang/go/issues/39491

### B07 golang.org/x/text: CVE-2021-38561
- **Advisory IDs:** CVE-2021-38561, GHSA-ppp9-7jff-5vj2, GO-2021-0113
- **Vulnerable:** v0.3.6; **first fixed:** v0.3.7
- **Entry point / input:** `language.ParseAcceptLanguage / language.Parse / MatchStrings (string)`; string (BCP 47 tag or Accept-Language header)
- **Class:** panic (out-of-bounds read)
- **What:** BCP 47 language-tag parsing can panic with an out-of-bounds read because of a mishandled index calculation.
- **Fix:** https://go.dev/cl/340830 ; https://go.googlesource.com/text/+/383b2e75a7a4198c42f8f87833eefb772868a56f (listed by vuln DB; commit page not fetched here)
- **Fuzz-reachable:** yes. single string into language.Parse/ParseAcceptLanguage; plain panic oracle.
- **Note:** Very clean benchmark entry.
- **Evidence:** https://github.com/advisories/GHSA-ppp9-7jff-5vj2; https://pkg.go.dev/vuln/GO-2021-0113; https://go.dev/cl/340830

### B08 golang.org/x/net/html: CVE-2021-33194
- **Advisory IDs:** CVE-2021-33194, GHSA-83g2-8m93-v3w7, GO-2021-0238
- **Vulnerable:** parent of fix commit: 4163338589ed626ba11276b63facaef1f55349d4 (module golang.org/x/net); **first fixed:** v0.0.0-20210520170846-37e1c6afe023
- **Entry point / input:** `html.Parse / ParseFragment / ParseFragmentWithOptions (io.Reader / context node)`; bytes (HTML)
- **Class:** hang (infinite loop)
- **What:** Crafted ParseFragment input causes an infinite loop (GHSA text); the vuln DB lists inHeadIM among affected symbols.
- **Fix:** https://github.com/golang/net/commit/37e1c6afe02340126705deced573a85ab75209d7 ("html: ignore templates nested within foreign content")
- **Fuzz-reachable:** yes. bytes into html.ParseFragment with a context element; hang oracle. ParseFragment needs a context node, so the generator must supply one.
- **Note:** Also shows a non-semver pin (pseudo-version) benchmark ref.
- **Evidence:** https://github.com/advisories/GHSA-83g2-8m93-v3w7; https://pkg.go.dev/vuln/GO-2021-0238; https://github.com/golang/net/commit/37e1c6afe02340126705deced573a85ab75209d7

### B09 golang.org/x/image/tiff: CVE-2024-24792
- **Advisory IDs:** CVE-2024-24792, GHSA-9phm-fm57-rhg8, GO-2024-2937
- **Vulnerable:** v0.17.0; **first fixed:** v0.18.0
- **Entry point / input:** `tiff.Decode (io.Reader)`; bytes (TIFF image)
- **Class:** panic
- **What:** Parsing a corrupt or malicious palette-color image with invalid color indices can panic.
- **Fix:** https://go.dev/cl/588115 (listed by vuln DB; commit page not fetched here)
- **Fuzz-reachable:** yes. bytes into tiff.Decode; plain panic oracle. Format-specific structure makes random bytes slow to reach the palette path: seed corpus helps.
- **Note:** Tests structure-aware seeding (a valid palette TIFF seed).
- **Evidence:** https://github.com/advisories/GHSA-9phm-fm57-rhg8; https://pkg.go.dev/vuln/GO-2024-2937; https://go.dev/issue/67624

### B10 github.com/ulikunitz/xz: CVE-2021-29482
- **Advisory IDs:** CVE-2021-29482, GHSA-25xm-hr59-7c27, GO-2020-0016
- **Vulnerable:** v0.5.7; **first fixed:** v0.5.8
- **Entry point / input:** `xz.NewReader(...).Read (readUvarint in the container reader)`; bytes (xz stream)
- **Class:** hang (infinite loop)
- **What:** readUvarint may not terminate its loop on malicious input.
- **Fix:** https://github.com/ulikunitz/xz/commit/69c6093c7b2397b923acf82cb378f55ab2652b9b ("xz: fix a security issue for readUvarint")
- **Fuzz-reachable:** yes. bytes into xz.NewReader + io.Copy to io.Discard; hang oracle. Needs a valid xz header prefix to reach block parsing (seed).
- **Note:** Fix landed in 2020-08, CVE and advisory in 2021.
- **Evidence:** https://github.com/advisories/GHSA-25xm-hr59-7c27; https://pkg.go.dev/vuln/GO-2020-0016; https://github.com/ulikunitz/xz/issues/35

### B11 github.com/tidwall/gjson: CVE-2020-36067
- **Advisory IDs:** CVE-2020-36067, GHSA-p64j-r5f4-pwwx, GO-2021-0054
- **Vulnerable:** v1.6.5; **first fixed:** v1.6.6
- **Entry point / input:** `gjson.Get(json, path) / GetMany / Result.ForEach`; two strings (JSON, path)
- **Class:** panic (slice bounds out of range)
- **What:** A crafted GET call panics with 'slice bounds out of range'.
- **Fix:** https://github.com/tidwall/gjson/commit/bf4efcb3c18d1825b2988603dea5909140a5302b ("Fix slice out of bounds panic")
- **Fuzz-reachable:** yes. two inputs: split the fuzz bytes into (json, path); plain panic oracle.
- **Note:** Tests multi-argument harness generation.
- **Evidence:** https://github.com/advisories/GHSA-p64j-r5f4-pwwx; https://pkg.go.dev/vuln/GO-2021-0054; https://github.com/tidwall/gjson/issues/196

### B12 github.com/buger/jsonparser: CVE-2020-35381
- **Advisory IDs:** CVE-2020-35381, GHSA-8vrw-m3j9-j27c, GO-2021-0057
- **Vulnerable:** v1.1.0; **first fixed:** v1.1.1
- **Entry point / input:** `jsonparser.Get / ArrayEach / EachKey / Delete (data []byte, keys ...string)`; bytes (JSON) plus path keys
- **Class:** panic (out-of-bounds read)
- **What:** A crafted GET call causes denial of service (CWE-125 out-of-bounds read).
- **Fix:** https://github.com/buger/jsonparser/commit/df3ea76ece10095374fd1c9a22a4fb85a44efc42 (merge of PR #221)
- **Fuzz-reachable:** yes. bytes plus a path; plain panic oracle.
- **Note:** vuln DB symbol list includes the library's own Fuzz* functions (FuzzDelete, FuzzEachKey), a hint that upstream fuzzed it.
- **Evidence:** https://github.com/advisories/GHSA-8vrw-m3j9-j27c; https://pkg.go.dev/vuln/GO-2021-0057; https://github.com/buger/jsonparser/pull/221; https://github.com/buger/jsonparser/issues/219

### B13 github.com/buger/jsonparser: CVE-2020-10675
- **Advisory IDs:** CVE-2020-10675, GHSA-rmh2-65xw-9m6q, GO-2021-0089
- **Vulnerable:** parent of fix commit: 1a29609e0929ccd5666069e2e7213c2c69fa4ac2 (no earlier tag exists below the fixed tag v1.0.0); **first fixed:** v1.0.0
- **Entry point / input:** `jsonparser.Delete (findKeyStart)`; bytes (JSON) plus path keys
- **Class:** hang (infinite loop)
- **What:** The library API allows an infinite loop via a Delete call.
- **Fix:** https://github.com/buger/jsonparser/commit/91ac96899e492584984ded0c8f9a08f10b473717 ("fix issue 188 (#192)")
- **Fuzz-reachable:** yes. bytes plus path into Delete; hang oracle.
- **Note:** Fixed version v1.0.0 has no semver predecessor tag, so the benchmark uses the fix commit's parent.
- **Evidence:** https://github.com/advisories/GHSA-rmh2-65xw-9m6q; https://pkg.go.dev/vuln/GO-2021-0089; https://github.com/buger/jsonparser/pull/192; https://github.com/buger/jsonparser/issues/188

### B14 github.com/gomarkdown/markdown: CVE-2024-44337
- **Advisory IDs:** CVE-2024-44337, GHSA-xhr3-wf7j-h255, GO-2024-3205
- **Vulnerable:** parent of fix commit: afa4a469d4f9a75c1dfba0b8c41775ee7cc7537e; **first fixed:** v0.0.0-20240729212818-a2a9c4f76ef5
- **Entry point / input:** `markdown.ToHTML / Parser.Parse (paragraph in parser/block.go)`; bytes (Markdown)
- **Class:** hang (infinite loop)
- **What:** Logic error in the paragraph function of parser/block.go leads to an infinite loop (empty list definition).
- **Fix:** https://github.com/gomarkdown/markdown/commit/a2a9c4f76ef5a5c32108e36f7c47f8d310322252 ("fix infinite loop with empty list definition (fixes #311)")
- **Fuzz-reachable:** yes, with a configuration choice. bytes into markdown.ToHTML, but the commit title points at definition lists: the parser must be built with the DefinitionLists extension (unverified which flag from the advisory text; check the diff).
- **Note:** Advisory text names pseudo-version ...20240729232818..., vuln DB says ...20240729212818...; both name commit a2a9c4f76ef5, so the commit is the stable reference (typo in the advisory).
- **Evidence:** https://github.com/advisories/GHSA-xhr3-wf7j-h255; https://pkg.go.dev/vuln/GO-2024-3205; https://github.com/gomarkdown/markdown/commit/a2a9c4f76ef5a5c32108e36f7c47f8d310322252

### B15 github.com/gomarkdown/markdown: CVE-2023-42821
- **Advisory IDs:** CVE-2023-42821, GHSA-m9xq-6h2j-65r2, GO-2023-2074
- **Vulnerable:** parent of fix commit: 7478c230c7cd3e7328803d89abe591d0b61c41e4; **first fixed:** v0.0.0-20230922105210-14b16010c2ee
- **Entry point / input:** `Parser.Inline -> citation (citation.go) with parser.Mmark extension`; bytes (Markdown)
- **Class:** panic (out-of-bounds read)
- **What:** With the Mmark extension set, malformed citation syntax makes the parser read outside the slice (citation.go line 69 per the advisory).
- **Fix:** https://github.com/gomarkdown/markdown/commit/14b16010c2ee7ff33a940a541d993bd043a88940 ("fix out-of-bounds read")
- **Fuzz-reachable:** yes, with a configuration choice. advisory states the parser must have parser.Mmark set: the generator must enable it.
- **Note:** Config-gated bug: a default-config harness cannot find it.
- **Evidence:** https://github.com/advisories/GHSA-m9xq-6h2j-65r2; https://pkg.go.dev/vuln/GO-2023-2074; https://github.com/gomarkdown/markdown/commit/14b16010c2ee7ff33a940a541d993bd043a88940

### B16 github.com/dhowden/tag: CVE-2020-29242
- **Advisory IDs:** CVE-2020-29242, GHSA-9xm8-8qvc-vw3p, GO-2021-0097
- **Vulnerable:** parent of first fix commit: 6b18201aa5c5535511802ddfb4e4117686b4866d (fixes span 4b595ed..d52dcb2, 2020-11-19/20); **first fixed:** v0.0.0-20201120070457-d52dcb253c63
- **Entry point / input:** `tag.ReadFrom(io.ReadSeeker) (ReadID3v2Tags, ReadAtoms, ReadDSFTags, readPICFrame)`; bytes (audio file with ID3/MP4/DSF tags)
- **Class:** panic (index out of range)
- **What:** Several index-out-of-range panics in tag parsers (the same fix series covers CVE-2020-29242..29245).
- **Fix:** https://github.com/dhowden/tag/commit/d52dcb253c63a153632bfee5f269dd411dcd8e96 ("fix panic on invalid input"); earlier bounds checks 4b595ed, 6b18201, a922134
- **Fuzz-reachable:** yes. bytes wrapped in bytes.NewReader into tag.ReadFrom; plain panic oracle; several distinct panic sites, so also tests deduplication.
- **Note:** Multi-bug entry (four CVEs, one fix series): good for dedupe/triage recall.
- **Evidence:** https://github.com/advisories/GHSA-9xm8-8qvc-vw3p; https://pkg.go.dev/vuln/GO-2021-0097; https://github.com/dhowden/tag/issues/77; https://github.com/dhowden/tag/issues/80

### B17 github.com/graphql-go/graphql: CVE-2022-37315
- **Advisory IDs:** CVE-2022-37315, GHSA-h3qm-jrrf-cgj3, GO-2022-0942
- **Vulnerable:** v0.8.0; **first fixed:** v0.8.1
- **Entry point / input:** `parser.Parse (type definition parser)`; string (GraphQL SDL)
- **Class:** stack overflow / infinite recursion
- **What:** Infinite recursion in the type definition parser.
- **Fix:** https://github.com/graphql-go/graphql/pull/642/commits/4188bd5b3877f7badb951b421cf66e0af2eacb22 ("Fix infinite recursion in type definition parser")
- **Fuzz-reachable:** yes. one string into language/parser.Parse; a fatal stack overflow is an unrecoverable crash that the fuzzer sees as a process crash.
- **Note:** True infinite recursion (not depth-limited), so small inputs are enough.
- **Evidence:** https://github.com/advisories/GHSA-h3qm-jrrf-cgj3; https://pkg.go.dev/vuln/GO-2022-0942; https://github.com/graphql-go/graphql/pull/642; https://github.com/graphql-go/graphql/issues/637

### B18 github.com/go-git/go-git/v5: CVE-2026-33762
- **Advisory IDs:** CVE-2026-33762, GHSA-gm2x-2g9h-ccm8, GO-2026-4909
- **Vulnerable:** v5.17.0; **first fixed:** v5.17.1
- **Entry point / input:** `plumbing/format/index Decoder.Decode (index v4 entries)`; bytes (git index file v4)
- **Class:** panic (slice out of bounds)
- **What:** Index v4 decoder does not validate the path-name prefix length before applying it to the previous path, giving an out-of-bounds slice operation.
- **Fix:** https://github.com/go-git/go-git/commit/e9b65df44cb97faeba148b47523a362beaecddf9 ("plumbing: format/index, Improve v4 entry name validation")
- **Fuzz-reachable:** yes. bytes into index.NewDecoder(...).Decode(&idx); plain panic oracle. A valid v4 header/checksum seed is needed because the decoder verifies structure first.
- **Note:** Recent (published 2026-03-30): useful to check against training-data contamination concerns for AI-guided harnesses.
- **Evidence:** https://github.com/advisories/GHSA-gm2x-2g9h-ccm8; https://pkg.go.dev/vuln/GO-2026-4909; https://github.com/go-git/go-git/releases/tag/v5.17.1

### B19 github.com/antchfx/xpath: CVE-2026-32287
- **Advisory IDs:** CVE-2026-32287, GHSA-65xw-vw82-r86x, GO-2026-4526
- **Vulnerable:** v1.3.5; **first fixed:** v1.3.6
- **Entry point / input:** `xpath.Compile(expr) then Expr.Evaluate / NodeIterator.MoveNext (logicalQuery.Select)`; string (XPath expression) plus a small fixed document
- **Class:** hang (infinite loop, 100% CPU)
- **What:** Boolean expressions that evaluate to true (e.g. "1=1" or "true()") cause an infinite loop in logicalQuery.Select.
- **Fix:** https://github.com/antchfx/xpath/commit/afd4762cc342af56345a3fb4002a59281fcab494 ("fix #121")
- **Fuzz-reachable:** yes. an expression string compiled and evaluated against a fixed node tree; hang oracle. A harness that only calls Compile will not find it (the loop is at evaluation time).
- **Note:** Second 'compile-then-use' example; trivial trigger once evaluation is exercised.
- **Evidence:** https://github.com/advisories/GHSA-65xw-vw82-r86x; https://pkg.go.dev/vuln/GO-2026-4526; https://github.com/antchfx/xpath/issues/121

### B20 github.com/go-jose/go-jose/v4: CVE-2026-116586
- **Advisory IDs:** CVE-2026-116586, GHSA-vvm8-gf78-28g4, GHSA-6mp9-8xrw-74r4 (duplicate per advisory text)
- **Vulnerable:** v4.1.4; **first fixed:** v4.1.5
- **Entry point / input:** `JSON parsing in jose.ParseSigned / ParseEncrypted (internal json decoder)`; string/bytes (deeply nested JSON)
- **Class:** stack overflow (fatal)
- **What:** Deeply nested JSON exhausts Go's stack; the process crashes (CWE-674).
- **Fix:** https://github.com/go-jose/go-jose/commit/a31af25836222f4c45d366d6e8f9b1049dd9935a ("json: limit stack depth (#290)")
- **Fuzz-reachable:** unsure. a Go stack overflow needs recursion deep enough to hit the 1 GB default stack limit: likely multi-megabyte inputs, far beyond a typical fuzz max length (libFuzzer-style default is 4 KB). Not verified how deep the pre-fix decoder recurses.
- **Note:** Published 2026-10-28; no vuln.go.dev ID in the index yet at the time of this check. Illustrates deep-recursion classes that need input-size-aware generation.
- **Evidence:** https://github.com/advisories/GHSA-vvm8-gf78-28g4; https://github.com/go-jose/go-jose/pull/290; https://github.com/go-jose/go-jose/releases/tag/v4.1.5

## Considered and left out

| Module | IDs | Fix | Why left out |
|---|---|---|---|
| github.com/getkin/kin-openapi | CVE-2026-100354 / GHSA-g8cf-rcjf-c8cf / GO-2026-6785 | fixed v0.149.0 | needs a circular allOf/anyOf/oneOf schema AND request/response data validated against it at runtime (two structured inputs, not a byte string) |
| github.com/pion/dtls/v2 | CVE-2022-29190 / GHSA-cm8f-h6j3-p25c / GO-2022-0460 | fixed v2.1.4; commit e0b2ce3592e8e7d73713ac67b363a2e192a4cecf | vuln DB symbols are Client/Dial (network handshake); needs a net.Conn-driven handshake harness, not a function over bytes |
| golang.org/x/crypto/ssh/agent | CVE-2025-47914 / GHSA-f6x5-jh6r-wrfv / GO-2025-4135 | fixed v0.45.0 | reachable through the agent protocol (client/server over a connection); not a simple byte function; fix CL 721960 not fetched |
| google.golang.org/protobuf (prototext) | CVE-2023-24535 / GHSA-hw7c-3rfg-p46j / GO-2023-1631 | vulnerable only >=1.29.0 <1.29.1; fix CL 475995 | affects a single release window and needs a message type; kept out to avoid a one-version benchmark |
| github.com/go-jose/go-jose/v4 (JWE decrypt) | CVE-2026-34986 / GHSA-78h2-9frx-2jm8 / GO-2026-4945 | fixed v4.1.4 | panic in JWE decryption needs a matching key/algorithm combination; the advisory lists no fix commit |
| github.com/shamaton/msgpack, github.com/jackc/pgproto3/v2 | CVE-2026-32284 / CVE-2026-32286 | no first patched version in the advisory (?) | excluded: no fixed version to benchmark against |

## Omitted on purpose: CVE-2026-45447

Our private notes mention a `digitorus` CVE-2026-45447. The public record does not support that: the GitHub advisory GHSA-f684-cpcq-j565 for CVE-2026-45447 is an OpenSSL advisory (PKCS#7 / S/MIME use-after-free, published 2026-06-09, references github.com/openssl/security commits) with no Go-ecosystem package. It is not in vuln.go.dev either. It is therefore not a Go library bug and is left out. The private header that cites it as a digitorus CVE should be re-checked (it may be a mislabelled reference).

## How Sagax would run it

For each entry in `benchmark.json`:
1. Fetch the module at `vulnerable_version` into a clean directory (tag, or the parent commit for the pseudo-version entries); no hand edits.
2. Run `sagax init` then `sagax run --time 10m` (the design's per-target budget); no hand-written harness. AI-assisted generation is allowed only if recorded and separately reported.
3. **Success** = a finding whose class matches the entry (panic / hang / stack overflow / memory-or-CPU amplification) and whose top frame is inside the advisory's affected function(s) (entry point or symbols in vuln.go.dev), reproduced by replay. A crash elsewhere is a separate new finding, not a hit. A hit must also be `fixed` when the same replay runs at `fixed_version` (the replay-on-latest check).
4. Report recall per class, time-to-first-hit, and false positives; report entries marked `unsure` separately so they do not hide misses; keep an explicit 'needs oracle X' column (hang/timeout oracle: B05, B06, B08, B10, B13, B14, B19; cost oracle: B02, B03; stack-depth: B17, B20).
5. Control: run each target at `fixed_version` for the same time; any finding there is a false positive or a new bug and is triaged, not counted.

Design-level lessons the benchmark exposes: harnesses must use returned values (B04, B19), take options/config (B05, B06, B14, B15), take multiple arguments (B11, B12), and the oracle set must include timeouts and cost growth; B20-style deep recursion needs size-aware input generation.
