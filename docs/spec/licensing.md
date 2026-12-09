# Licensing of the engine

Status: decided 2026-12-09 by Andrei; text of the license is the unmodified FSL-1.1-ALv2 template (fsl.software, SPDX `FSL-1.1-ALv2`) with the year and licensor filled in. Not reviewed by a lawyer yet.

## What was asked for

A license that (1) lets enterprises use the engine inside their own company, (2) lets the author later sell a hosted service of it, (3) does not let others build a commercial service from it. Chosen: FSL, because it states exactly that without a custom grant (BSL would need one), and it turns into Apache 2.0 two years after each version is released.

## What it does and does not do

- Internal use, non-commercial research and education, and professional services to a licensee are permitted. A competing commercial product or service (substitutes for the engine, or offers the same or similar functionality) is not.
- The author is the licensor, so the license does not bind the author: a paid hosted service is open to the author alone.
- It is not open source (OSI) until the two years pass. Public text must say "source-available", not "open source".
- Already published versions stay Apache 2.0. The public repository `keyorixhq/corobix` (Apache 2.0) holds the shell layer and an early engine (`discover`, `target`, `cmd`, commit `8caa137`, 2026-12-07). The root `LICENSE` is therefore left as it is; the FSL applies from `engine/LICENSE` on, to versions published under it.

## Open points

1. Licensor name: set to the person (Andrei Beshkov), the sole author of all 105 public commits. Move to Keyorix S.L. only if the company is to own the code; this is a decision about who owns the work, not about wording.
2. Before accepting any outside contribution: a CLA (or a DCO plus an explicit grant), or the author cannot relicense later. Applies to co-founders too.
3. Third-party consultancies running the engine for clients are outside "professional services to a licensee" unless the client is itself a licensee; a lawyer should say whether to state this more explicitly.
4. Authorship of generated code: protection by copyright needs human authorship in many jurisdictions; tell the lawyer how much of the code was written with an AI tool.
5. Trademark "Corobix" is not covered by the license (the FSL denies trademark rights) and is not registered.
6. Public wording: checked 2026-12-09. The only "open-source" in the current public texts is the public README line about the 34 open-source Go libraries that were fuzzed, which is correct. Talks describe the method, not the engine. Nothing to change now; recheck any new text about the engine before it goes out.
