# Sagax: name check and landscape (research, 2026-11-06)

Nothing in this file was built or posted. Items marked UNVERIFIED could not be checked from this session (many sites, incl. github.com, pkg.go.dev and package registries, are not on the fetch allowlist; searches returned titles only).

## 1. Name check

Latin meaning (verified): Lewis & Short, "sagax": "of quick perception, whose senses are acute"; sense I.A "chiefly of the acute sense of smelling in dogs", citing Columella ("canes si advenientem sagaciter odorantur"). Wiktionary: "keen-scented", from sagio "I perceive" + -ax. The hunting-dog metaphor is correct. Sources: https://alatius.com/ls/index.php?l=sagaces , https://en.wiktionary.com/wiki/sagax

Findings for the name itself:
- Sagax Group, LLC (Weston, Florida): software development/consulting, ~0-1 employees, sagaxgroup.com. Different domain, tiny, general consulting. https://www.leadiq.com/c/sagax-group-llc/5a1dabc92300005300a0d3f0
- US trademark SAGAX, serial 78077758, filed 2001-08-06, status LIVE per aggregator, owner an individual, classes 35/36 (advertising, insurance/financial). Not software classes. https://markinton.com/trademark/sagax-78077758
- Sagax Products, Inc.: 3 US trademarks in chemicals (class 1) and cordage (class 22). Unrelated field. https://trademarkdir.com/owner/sagax-products-inc
- Hugging Face: a user named sagaxdotai (Ernest Spicer) and a member org sagaxlearn; avatar text references sagax.ai. Suggests someone uses "sagax.ai" in some form, purpose unknown (minimal, mostly empty profile). https://huggingface.co/sagaxdotai/activity/all
- No fuzzing, security or devtools product or company named Sagax appeared in searches (several queries). This is absence of evidence from a search engine, not a registry check.

UNVERIFIED: github.com/sagax* users/orgs/repos (fetch blocked), Go module paths on pkg.go.dev (blocked), npm / PyPI / crates.io / Homebrew (searches returned nothing relevant but are not authoritative), domains sagax.dev/.io/.sh/.ai/.com (could not resolve or whois; sagax.ai seems to be in use by someone), EUIPO eSearch / TMview / Spanish OEPM and USPTO search (not fetchable). Class 9/42 coverage in the EU is therefore unknown.

Verdict: probably free in the fuzzing/devtools space, but NOT cleared. Treat as "free, pending a 20-minute manual check": github.com/search?q=sagax (users, orgs, repos), pkg.go.dev search, EUIPO eSearch plus OEPM for classes 9 and 42, and whois for sagax.dev/.io/.sh. Plan around the risk that sagax.ai/.com are taken (use sagax.dev or a getsagax name, module path github.com/<org>/sagax).

Fallbacks (checked only lightly, all UNVERIFIED beyond what is stated):
- Segugio (Italian: scent hound). Exists as a small GitHub malware-analysis tool (~151 stars, last updated 2024-09), so same-name collision in security: https://relatedrepos.com/gh/reecdeep/segugio . Not recommended.
- Vestigator / Vestigium (Latin: tracker / footprint): no search hit for a fuzzing tool, but not checked on registries.
- Odorus / Odorata: no check performed.
Recommendation: keep Sagax, do the manual registry check before publishing.

## 2. Landscape (late 2026), Go-first lens

| Tool | What it is | License / price | Friction | Go | Triage / explanation | Air-gap / local LLM |
|---|---|---|---|---|---|---|
| Go native `go test -fuzz` | Built-in coverage-guided fuzzing, you write the harness | BSD, free | None, but harness writing is on you | Yes (native) | None (crash input files only) | N/A (no AI) |
| gosentry (Trail of Bits) | Fork of the Go toolchain: LibAFL engine, struct-aware and grammar (Nautilus) fuzzing, detectors (int overflow, truncation, races, goroutine leaks, panic-on, timeouts) | License not confirmed in sources I could fetch | Use a forked `go` binary; existing harnesses unchanged | Yes, Go-only | No triage tooling described; cgo not mentioned | N/A (no AI) |
| OSS-Fuzz / OSS-Fuzz-Gen | Google continuous fuzzing; LLM target generation using Fuzz Introspector | OSS-Fuzz free for accepted OSS projects; Gen license not confirmed from the page | Needs OSS-Fuzz project onboarding; Gen documented for C/C++, "beyond C/C++" listed as future work | OSS-Fuzz supports Go via libFuzzer; AI generation for Go not documented | Dedup/triage on the OSS-Fuzz side, not a local explainer | Not local-LLM oriented |
| google/oss-fuzz "fuzzing-go-expert" agent skill | Skill for AI agents to write/build/validate Go fuzz targets for OSS-Fuzz (first seen 2026-05-28, 8 installs) | Open | Needs OSS-Fuzz base image and project.yaml | Yes | No | No |
| Code Intelligence CI Fuzz / Spark | Commercial fuzzing platform, Spark = LLM fuzz-test generation | Paid tiers per language/seat; Starter/Small Team/Enterprise, first month free; Go not listed on pricing page; Spark docs show C/C++ build flow | Needs LLM deployment, compile_commands.json, build templates | Go not listed (Java, JS/TS, C/C++) | Reports crashes; Spark ranks functions | Spark needs an LLM deployment; air-gap not documented |
| Mayhem (ForAllSecure) | Commercial binary/source fuzzing platform | Paid | Platform onboarding | Go support not confirmed (blog fetch blocked) | Triage in platform | Not confirmed |
| Big Sleep (Google) | AI agent that reviews code/commits for bugs; found a SQLite stack overflow that 150 CPU-hours of fuzzing missed | Research, not public | N/A | N/A | Yes, findings | No |
| Buttercup (Trail of Bits, AIxCC 2nd) | Open-source AI+fuzzing system: find, reproduce and patch; reported 28 vulns found, 19 patches | Open source (license not stated on the page) | Designed for laptop to Kubernetes; requirements not on the page | "many languages", unspecified | Reproduces before reporting; patch generation | Local LLM support not stated |
| Atlantis (Team Atlanta, AIxCC 1st) | Open-source CRS, MIT license | MIT | Infrastructure-heavy (example architecture dir); resource needs not stated | Unconfirmed | Triage in the name; details not fetched | Not stated |
| AIxCC overall | 7 finalist systems released under OSI licenses; final round: 54 synthetic vulns found / 43 patched, 18 real vulns (6 C, 12 Java), ~$152 per task | See above | Competition-grade, built for C and Java | Go not in the headline results | Yes in the CRSs | Not generally |
| OpenAI Aardvark / Codex Security | LLM agent, threat model, scans commits, validates in a sandbox, proposes patches. Not fuzzing | Research preview for ChatGPT Enterprise/Business/Edu, free for a month then unstated | Cloud product | Languages not listed | Yes, step-by-step explanation, patch | No |
| Anthropic Claude Security (public beta 2026-04-30) | Vulnerability scanning in claude.ai for Enterprise; confidence rating, reproduction steps, patch via Claude Code | Enterprise tier, pricing not stated | Cloud product | Not stated | Yes | No |
| CodeQL / Semgrep | Static analysis, different class | n/a | n/a | Yes | Yes | Yes (static) |

Academic: HarnessAgent (arXiv 2512.03420) generates fuzz harnesses for C/C++ (243 OSS-Fuzz projects, ~81-87% three-shot success; found 15 new vulns). No Go. OSS-Fuzz-Gen is likewise C/C++ first. https://arxiv.org/abs/2512.03420

Sources: https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./ ; https://www.trailofbits.com/buttercup/ ; https://darpa.mil/news/2025/aixcc-results ; https://github.com/Team-Atlanta/aixcc-afc-atlantis ; https://google.github.io/oss-fuzz/research/llms/target_generation/ ; https://www.skills.sh/google/oss-fuzz/fuzzing-go-expert ; https://docs.code-intelligence.com/ai-test-agent/spark ; https://code-intelligence.com/product-pricing ; https://openai.com/index/introducing-aardvark ; https://www.securityweek.com/google-says-its-ai-found-sqlite-vulnerability-that-fuzzing-missed/ ; https://letsdatascience.com/news/anthropic-launches-claude-security-for-vulnerability-scannin-8bae6f5a

UNVERIFIED in this section: gosentry's license and install steps (github blocked), Buttercup's license and local-LLM support, Atlantis language support, Mayhem's Go support and pricing, Fuzzbuzz status (search gave nothing), whether any Go-specific AI harness generator exists beyond the OSS-Fuzz skill (none found, not proof of absence), OSV/GitHub-native fuzzing integrations (not researched), Diffblue (not researched).

## 3. Gap analysis (what Sagax could own)

1. Zero-setup Go harness generation with oracle selection. Found nobody doing AI harness generation for Go outside the OSS-Fuzz skill, and that requires OSS-Fuzz onboarding. gosentry improves the engine but you still write the harness. Strong gap.
2. False-positive discipline: planted-defect self-tests and controls per oracle, pre-registered success rules. No tool found that ships this as a feature; AI tools reduce false positives via LLM confidence (Claude Security) or sandbox reproduction (Aardvark, Buttercup) but none showed oracle self-tests. Differentiator, and the honest-engineering story for talks.
3. cgo-boundary checks (death oracle, RSS/thread accounting, truncation sweeps, NUL differential, serial-vs-parallel). gosentry article does not mention cgo; none of the others do. Strong gap, and cgofuzz already exists locally.
4. Triage that explains in plain language and replays on latest ("already fixed upstream"). Cloud agents explain, but none found that replays a crasher on the latest release to say fixed/not fixed. Own this.
5. Air-gapped / local-model operation. Aardvark, Claude Security, Big Sleep are cloud/enterprise; Spark needs an LLM deployment; local-LLM support for Buttercup/Atlantis not confirmed. Positioning fit with Keyorix, unverified competitively.
6. Differential families (version-diff, cross-implementation, sibling entry points). Not seen in any listed tool; this is novel and already prototyped in fuzz-corpus.

## 4. What should change the plan
- gosentry is the closest engine competitor and is Go-only, from a credible vendor; decide early whether Sagax wraps/uses gosentry as an engine option (reuse, not compete) and keeps its value in harness generation, oracles and triage.
- AIxCC systems prove AI+fuzzing works but are heavy and C/Java-focused; "light, Go-first, runs on a laptop, works without AI" is a real wedge.
- Cloud AI scanners (Aardvark, Claude Security) are strong on explanation; avoid competing on LLM reasoning, compete on reproducible, deterministic findings that need no cloud.
- Do the manual name/registry check before publishing anything (sagax.ai seems used by someone).
