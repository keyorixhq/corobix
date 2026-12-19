# kin-openapi: retro-discovery pins and defect classes

Module: `github.com/getkin/kin-openapi`. Kept: advisories published after 2026-06-30 (Go vulnerability database `published` date; the fix-commit
date is also after the cutoff for every row). Vulnerable commit = parent of the earliest fix commit; vulnerable release = the
latest tag reachable from it. Recipe: `pin.sh kin-openapi <advisory-id>` checks the vulnerable commit out into a scratch directory
and verifies it; `tools/pin-all.sh kin-openapi` does it for every row and writes `pin-verification.tsv` (`git rev-parse HEAD` per advisory).
Severity is not available (the GitHub advisory API is not reachable from the session; the Go database has no severity).

| advisory | GHSA | published | vulnerable commit | vulnerable release | fix commit(s) | first tag with fix | vulnerable function |
|---|---|---|---|---|---|---|---|
| GO-2026-6095 | GHSA-r277-6w6q-xmqw | 2026-08-18 | `c9476701743509b5c9ed05858554eacf30672398` | v0.143.0 | `f0407d53b0730280266f454b755010e7eeb985da` | v0.144.0 | `openapi3filter.ValidationHandler.Load` |
| GO-2026-6112 | GHSA-jpcw-4wr7-c3vq | 2026-08-18 | `3e5d7f4d5a0c335d8085de5c0e552efe61e37e03` | v0.143.0 | `68ac2affa325514d7d6e731204d6a1edf6bdff64` | v0.144.0 | `openapi3filter.ValidateParameter` |
| GO-2026-6274 | GHSA-mmfr-pmjx-hw9w | 2026-08-25 | `98d956447b64eaa10d3570a80b3be1a2849945f1` | v0.140.0 | `1d0a337c9b1570fab283be8a04c8af6e43b9a22c` | v0.141.0 | `openapi3filter.ConvertErrors` |
| GO-2026-6275 | GHSA-xhj3-7xw9-vr34 | 2026-08-25 | `61f37b693702a391985bd49638954004eda0135e` | v0.141.0 | `1223a0f215d2cf9beb2d9eb9ea2649d001c21388` | v0.142.0 | `openapi3filter.ValidateRequest` |
| GO-2026-6769 | GHSA-23vg-4cjm-66q5 | 2026-11-05 | `435c5db68d177dc136c98849a3783bf79087b27e` | v0.146.0 | `eda80e2676e9f577ceed2dd80e64f16083edb041` | v0.147.0 | `openapi3filter.ValidationHandler.ServeHTTP` |
| GO-2026-6783 | GHSA-fh4f-47mf-f2gj | 2026-11-05 | `27bc0285c3828cb4c372f4b142794b22d383186d` | v0.144.0 | `f1a5b523b82868d2d9be2e116b4e942892be72c3` | v0.145.0 | `routers/gorillamux.Router.FindRoute` |
| GO-2026-6785 | GHSA-g8cf-rcjf-c8cf | 2026-11-05 | `4487f198ab8be0c37d6ca72c54f5dca4dc25270e` | v0.148.0 | `9245cef66c840e27a08409a8a5cd0ee930c5bcff` | v0.149.0 | `openapi3.Schema.VisitJSON` |
| GO-2026-6787 | GHSA-h4r5-mxv5-8mjc | 2026-11-05 | `947498e5a6bd4d8424522052f8ef6c1bb556d47e` | v0.145.0 | `d090e36b2f1c42c898ba2a687a8f6e25f5ca727f` | v0.146.0 | `openapi3filter.ValidateRequest` |
| GO-2026-6789 | GHSA-mh7x-f8wq-4jhx | 2026-11-05 | `f1a5b523b82868d2d9be2e116b4e942892be72c3` | v0.144.0 | `88aa64c7cbd03ecadbb419c473bdcaa8b0124c6b` | v0.145.0 | `openapi3.Loader.LoadFromData` |
| GO-2026-6790 | GHSA-p6wj-qrr4-pgh5 | 2026-11-05 | `c11a4812ba7be3ee3d81453be0c397ee84c238d5` | v0.142.0 | `30e292371a89ca6d1f91a9553e0aa518b49f838d` | v0.143.0 | `openapi3filter.ValidateRequest` |
| GO-2026-6795 | GHSA-rj39-cv6w-8wv7 | 2026-11-05 | `53c2ab1f62ca51165d5e8f7dae315d337fd323c3` | v0.147.0 | `4487f198ab8be0c37d6ca72c54f5dca4dc25270e` | v0.148.0 | `openapi3.T.Validate` |
| GO-2026-6800 | GHSA-vrcc-3ch7-hppw | 2026-11-05 | `9245cef66c840e27a08409a8a5cd0ee930c5bcff` | v0.148.0 | `9814d1f2b212f3508bf52296aa9e248b2122a5a9` | v0.149.0 | `openapi3filter.ValidateRequest` |
| GO-2026-6804 | GHSA-74vm-87hj-r66f | 2026-11-05 | `d090e36b2f1c42c898ba2a687a8f6e25f5ca727f` | v0.145.0 | `f5441d67f855ed34d975b3b85665764644ab1459` | v0.146.0 | `openapi3filter.ValidateResponse` |

## Defect class and oracle

Classified from the advisory title, the Go-database symbol list and the fix location, not from reading the fix diffs.

| advisory | defect class | reachable by a Go fuzz target? | oracle needed |
|---|---|---|---|
| GO-2026-6095 | authentication logic (default authenticator accepts) | no, not with a crash oracle | stronger: policy oracle (a request without credentials to an operation with a security requirement must be rejected); needs a spec with security schemes and a handler built with default options |
| GO-2026-6112 | nil dereference (content parameter without schema) | yes | crash; input must be a spec document plus request, not bytes alone |
| GO-2026-6274 | nil dereference (malformed multipart body) | yes | crash; needs a request generator with a multipart content type and a spec that declares it |
| GO-2026-6275 | resource exhaustion (deepObject query decoding) | partly | bounded-work oracle (time or allocation growth against input size); a crash oracle only fires on out-of-memory |
| GO-2026-6769 | authorization logic (encoded-path confusion) | no, not with a crash oracle | stronger: differential or metamorphic (the operation and security requirement chosen for a path must not change under percent-encoding variants of the same path) |
| GO-2026-6783 | panic (non-canonical or unsupported HTTP method) | yes | crash; small input space (method string, path), cheapest target |
| GO-2026-6785 | unbounded recursion (circular schemas), fatal stack overflow | yes | crash (fatal error aborts the fuzz worker); needs a generator that builds cyclic $ref graphs, random bytes rarely do |
| GO-2026-6787 | repeated work (regexp compiled per call) | partly | cost oracle (CPU growth with input size or repeat count); not a crash |
| GO-2026-6789 | panic (self-referential additionalProperties $ref) | yes | crash; document-level input |
| GO-2026-6790 | nil dereference (OpenAPI 3.1 array schema without items) | yes | crash; needs a 3.1 document plus a request |
| GO-2026-6795 | panic on YAML NaN/Inf values (OpenAPI 3.1 validation) | yes, if the input is YAML | crash; input must go through the YAML path, a JSON-only generator cannot produce the value |
| GO-2026-6800 | nil dereference (array schema without items) | yes | crash; same shape of input as GO-2026-6790 |
| GO-2026-6804 | nil dereference (header declared with content) | yes | crash; needs a spec plus a response |
