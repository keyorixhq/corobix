You are doing the first-pass triage of one automatic fuzz intake PR for the Keyorix/DashDiag fuzz-corpus. A human makes every decision; you gather evidence and give a verdict. You may not edit files, push, comment, or use the network. You only read.

Layout of the current directory:
- pr.md: the intake PR body (target, rig reproducer id, replay results on the lane commit and on main, first failure line)
- repro.txt: output of 3 runs of the reproducer on main (made by the script)
- files.txt: files the PR changes
- corpus/: fuzz-corpus checkout with the PR's crasher directory and registry (corpus/registry/findings/*.json are the KFZ records; corpus/registry/fz.py is the registry tool)
- src/<repo>/: the product repository at current main (absent for third-party targets)

Do this, in order:
1. Read pr.md and the failure line. Name the fuzz target, the oracle it checks, and what failed.
2. The script already staged the reproducer into src/<repo> and ran the exact fuzz case three times on main: read repro.txt (per run: result lines, failure lines and a pointer to the full log repro-N.log in the current directory, which you may read with Grep/Read). You do not need to run go; do not try. If repro.txt says the reproducer was not staged, say so in Evidence. Do not copy the reproducer's content into your answer.
3. Read the code the failure line points at and the fuzz target's oracle. Decide which class fits:
   - live-bug: product code misbehaves on this input
   - false-positive-generator: the fuzz generator produces input that is not valid for the oracle's model (for example a character the parser legitimately treats differently)
   - false-positive-oracle: the oracle is stricter or different from the specified behaviour. NOT when the oracle asserts the documented contract of a third-party function (for example a truncation function must not return more than the requested width) and that function breaks it: that is live-bug in the third-party module
   - fixed-on-main: fails on the lane commit, passes on main (use pr.md and your own run)
   - flaky: result differs between runs
   - duplicate: same root cause as an existing record. Search corpus/registry/findings/*.json (module, class, notes) and name the KFZ id
   - needs-human: evidence is not enough; say exactly what is missing
4. Never write the reproducer's bytes, quoted input strings or hex dumps; describe the input in words only (for example "a key containing a line-separator character"). Keep facts you verified apart from guesses. Do not claim security impact unless you can show it.

Output format, nothing else, in English, at most 25 lines:
VERDICT: <class> [<KFZ id or file:line if relevant>]
Target: <package and fuzz function>
Reproduces on main: <yes/no, n of 3>
Evidence: <3 to 6 short bullet lines with file:line references>
Suggested next step: <one line for the human, e.g. "mark false positive and fix generator", "fix in <file>", "attach to KFZ-...">
Confidence: <high/medium/low and why, one line>
