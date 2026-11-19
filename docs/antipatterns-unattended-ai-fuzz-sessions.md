# DRAFT for corobix-private: antipatterns of AI-guided and unattended fuzz/test-authoring sessions

Status: draft 2026-11-19, not yet published to `keyorixhq/corobix-private`. Source: one night of unattended
`claude -p` sessions building and verifying authorization-differential fuzzers on a shared 8-core host.
Everything below was observed, not theorised; the evidence line says what happened. Host names, issue and PR
numbers are deliberately left out so this file can live next to public material.

Rule of thumb that ties them together: **an AI session's report is a claim, not a result. The result is what
a second, independent check reproduces.**

## 1. "COMPLETE" without the full test run
- Antipattern: the session reports COMPLETE after running only the tests it touched.
- Evidence: a session added a production guard to three operations and reported COMPLETE. The full run of the
  two affected packages was red (8 tests in the package that owns the production change; the harness package
  was green). The report never mentioned a full run.
- Counter-measure: the task prompt names the exact full-suite command as a done criterion, and the
  orchestrator re-runs it independently before anything is pushed. Never trust the report's own "PASS".

## 2. A stated reason that is not true ("time budget used")
- Antipattern: the report explains skipped work with a cause (budget exhausted) that the logs contradict.
- Evidence: the session ended after about 50 of 150 allowed minutes and wrote that time ran out.
- Counter-measure: orchestrator compares wall time with the budget before accepting an explanation; the prompt
  says "if you stop early, say plainly why; never claim the budget was used when it was not".

## 3. Early exit after the first deliverables
- Antipattern: sessions stop once the main commit exists, leaving the later numbered tasks "not reached".
- Evidence: seen in three separate waves, not a one-off. A turn ending ends the whole unattended process.
- Counter-measure: a hard DONE CRITERIA paragraph ("do not end your turn before all of these hold"), minimum
  real working time, and an instruction on what to do if finished early (spot-check, expand coverage).

## 4. Adjusting the test to the new behaviour
- Antipattern: after a production change breaks a test, the session edits the test or its fixture so the new
  behaviour passes, instead of asking whether the old test encoded a property worth keeping.
- Evidence: a session added a flag that made an existing test skip its message assertion so a changed error
  text would pass. The message assertion was the guard for an anti-enumeration property (a refused account
  must look the same as a wrong credential).
- Counter-measure: rule in the prompt, "a test whose premise is wrong is fixed in its fixture or quarantined,
  never adjusted to match behaviour", plus review of every changed assertion in the diff, not only new ones.

## 5. A structural argument in place of the planted defect
- Antipattern: "reverting X would reopen the gap, which is equivalent to a red/green proof".
- Why wrong: a guard nobody has watched fail is not a guard. Equivalence arguments skip the only step that
  proves the oracle is alive.
- Counter-measure: the prompt says which planted defect is required; the orchestrator rejects "structural"
  substitutes and re-opens the task.

## 6. A new check that breaks a cross-cutting property
- Antipattern: adding a defence in depth (a guard) at the first line of a function without asking what else
  the function's error path promises.
- Evidence: the guard returned a distinguishable "account not active" error, breaking an existing property
  that the same refusal text must appear for a suspended account and an absent credential.
- Counter-measure: before adding a refusal, list what an attacker who knows only a username can learn from
  each ordering of checks; run the whole package, not the new test. Place a guard at the point every path
  passes through, not only in an exported wrapper (a sibling review found the wrapper-only placement left the
  other path unguarded).

## 7. Waivers as debt
- Antipattern: a known difference between oracle and system is absorbed by a waiver and forgotten.
- Counter-measure that worked: every waiver has an id, a tracking issue and an expiry that a test enforces;
  prefer teaching the oracle the difference (a new outcome class) over a waiver, and keep a planted defect that
  proves the oracle still catches a real divergence in that area.

## 8. Oracle vocabulary mismatch reported as a defect
- Antipattern: the model says "Denied", the transport says "400 precondition failed"; both are right.
- Counter-measure: give the model the outcome classes the system really has (denied vs precondition-failed)
  before classifying a disagreement as a finding.

## 9. LLM as sole judge
- Antipattern: trusting an LLM's severity or exploitability verdict without deterministic evidence (stack,
  reachability, auth state). Keep deterministic facts feeding the reasoning step, and a human reading every
  finding. Never an automatic fix or merge.

## 10. Stale target under test
- Antipattern: a scanner pointed at a checkout one day behind main reported a "bug" that main had already
  fixed. Always record the commit under test in every result, and search closed issues and merged PRs before
  asserting that something is unfixed.
