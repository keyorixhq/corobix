"""fz_ai_triage.py: AI-T1 structured first-pass triage for new intake records.

Standard library only (no pip dependencies; LLM call uses urllib.request).
Never stores crash bytes: operates on already-scrubbed replay output from fz_scrub.scrub();
the scrub layer guarantees no quoted literals, no hex byte tokens, and no input content
survive into the text this module ever sees or transmits.

Two clearly separated stages:
  Stage 1 — gather_evidence(): deterministic, no LLM calls.  Extracts crash class / stack
             frames / module / surface heuristics from the scrubbed replay output that
             fz_intake.replay() already computed.
  Stage 2 — reason_about_triage(): calls the Anthropic Messages API with the deterministic
             evidence and returns a structured triage_note dict.

Wire-in: fz.py intake --triage (flag-gated, default off).  Without --triage the intake
behaviour is unchanged.

POLICY BOUNDARY (AI-T1, enforced here and never overridden):
  triage_note is a first-pass note for a human to read.  It is never an auto-classification
  that skips human judgment.  Every note carries generated_by and policy fields that say so.

FUTURE TODO: when keyorix-audit-tooling/entrypoints.json exists, load it in
gather_evidence() and use auth_state/middleware_chain/authz_mechanism to populate
trust_boundary from real deterministic data instead of the heuristic currently used.
See https://github.com/keyorixhq/keyorix — the repo does not hold this file yet.
"""
import json, os, re, urllib.request

import fz_scrub

# Registry class taxonomy (extracted from findings/*.json 2026-11-20).  Used in the
# LLM prompt so root_cause_class stays aligned with the existing vocabulary.
TAXONOMY = [
    "algorithmic-complexity", "arithmetic-overflow", "atomicity-partial-commit",
    "auth-bypass-signature-wrapping", "auth-cache-race",
    "authz-error-swallowed-fail-safe",
    "best-effort-panic-masks-commit", "codec-asymmetry",
    "crash-consistency-data-loss",
    "dos-memory", "dos-memory-decompression",
    "fail-open", "fail-open-empty-value", "fail-open-missing-expiry",
    "fail-open-protocol-misread", "fail-open-status-check", "fail-open-validation",
    "functional-bug", "identity-normalisation", "information-exposure-exception-text",
    "input-validation", "jwt-constraint-gap",
    "lenient-decoding", "local-file-read", "logic-differential",
    "matcher-differential", "memory-amplification",
    "nondeterminism-partial-mutation-on-error",
    "oracle", "oracle-drift", "oracle-too-strict", "oracle-violation",
    "panic-dos", "panic-index-slice-out-of-range", "panic-malicious-server",
    "panic-nil-deref", "panic-oob", "panic-parser",
    "parser-differential", "parser-differential-url-validation",
    "privilege-escalation-missing-ceiling", "protocol-reply-misread",
    "replay-false-ok", "resource-lifecycle",
    "revocation-cache-gap",
    "roundtrip-defect", "roundtrip-mismatch",
    "search-fold-mismatch", "signature-attribute-unchecked",
    "ssrf-guard-bypass", "ssrf-guard-hardening", "ssrf-redirect-follow",
    "terminal-escape-injection",
    "type-confusion-unvalidated-id",
    "unbounded-client-defaults", "unbounded-prealloc", "unbounded-recursion",
    "unbounded-redirect-follow", "unbounded-response-size",
    "uniqueness-fold-mismatch", "unrecovered-driver-panic",
    "validation-gap", "wire-contract-mismatch",
]

# Heuristic: function-name substrings that suggest attacker-controlled parser input.
_PARSER_TOKENS = re.compile(
    r"(?i)parse|decode|unmarshal|deserializ|read|scan|lex|tokeniz"
    r"|compile|validate|load|from"
)

# Heuristic: function-name substrings that suggest the code runs after authentication.
_AUTH_TOKENS = re.compile(
    r"(?i)auth|session|token|jwt|claim|scope|permission|role|revoke"
    r"|credential|secret|middleware|handler|serve"
)

_DEFAULT_MODEL = "claude-haiku-4-5-20251001"
_ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
_API_VERSION = "2023-06-01"

POLICY_NOTE = (
    "structured first-pass for human review only; "
    "never an auto-classification that skips human judgment"
)
GENERATED_BY = (
    "fz_ai_triage v1 "
    "(deterministic-evidence + LLM; human review required before any action)"
)


# ---------------------------------------------------------------------------
# Stage 1 — deterministic evidence gathering (no LLM calls)
# ---------------------------------------------------------------------------

def gather_evidence(record, replay_outputs, fuzz_func=None):
    """Stage 1: extract deterministic facts from replay outputs.

    record        — the new record dict (fields: id, module, scope, class, ...)
    replay_outputs — list of (failed: bool, scrubbed_output: str) from fz_intake.replay()
    fuzz_func     — the Fuzz function name (e.g. 'FuzzTimestampParse'), if known

    Returns an evidence dict.  No LLM calls.  Never stores or returns crash bytes:
    replay_outputs is already the product of fz_scrub.scrub(), which drops all quoted
    literals and hex byte tokens that could carry input content.
    """
    failing = [text for ok, text in replay_outputs if ok]
    all_texts = [text for _, text in replay_outputs]

    if not all_texts:
        return _empty_evidence(record, fuzz_func)

    # Use the first failing output for classification; fall back to any output.
    primary = failing[0] if failing else all_texts[0]

    cls, sub = fz_scrub.classify(primary)
    module = record.get("module", "")

    # frame extraction: pass no harness_module so library frames are preserved for triage.
    # (fz_intake.replay uses h["module"], the harness, not the library; here we want to see
    # the library's own frames since those describe the root cause.)
    fr = fz_scrub.frames(primary, harness_module="")

    has_stack = bool(fr)
    quality = "good-stack" if has_stack else ("frameless" if primary.strip() else "no-output")
    if len(failing) < len(replay_outputs) and failing:
        quality = "flaky-" + quality

    # Surface heuristics: derive from function name and frames (no input bytes involved).
    fn_text = " ".join(fr) + " " + (fuzz_func or "") + " " + (record.get("title", ""))
    is_parser_surface = bool(_PARSER_TOKENS.search(fn_text))
    is_auth_surface = bool(_AUTH_TOKENS.search(fn_text))

    # First non-trivial line from the failing output for the evidence summary.
    first_line = ""
    for ln in primary.splitlines():
        s = ln.strip()
        if s and not s.startswith("=") and not s.startswith("PASS") and len(s) > 10:
            first_line = s[:120]
            break

    return {
        "crash_class": cls,
        "crash_subtype": sub,
        "frames": fr,
        "has_stack": has_stack,
        "quality": quality,
        "module": module,
        "scope": record.get("scope", "unknown"),
        "record_class": record.get("class", ""),
        "fuzz_func": fuzz_func or "",
        "is_parser_surface": is_parser_surface,
        "is_auth_surface": is_auth_surface,
        "first_failing_line": first_line,
        "n_failing": len(failing),
        "n_runs": len(replay_outputs),
    }


def _empty_evidence(record, fuzz_func):
    return {
        "crash_class": "unknown", "crash_subtype": "", "frames": [],
        "has_stack": False, "quality": "no-output",
        "module": record.get("module", ""), "scope": record.get("scope", "unknown"),
        "record_class": record.get("class", ""), "fuzz_func": fuzz_func or "",
        "is_parser_surface": False, "is_auth_surface": False,
        "first_failing_line": "", "n_failing": 0, "n_runs": 0,
    }


# ---------------------------------------------------------------------------
# Stage 2 — LLM reasoning (Anthropic Messages API via urllib.request)
# ---------------------------------------------------------------------------

def build_prompt(record, evidence):
    """Format deterministic evidence as a Claude-ready prompt.

    The prompt supplies ONLY the gathered evidence fields to the LLM — no raw bytes,
    no input content, no data outside what gather_evidence() returned.
    """
    taxonomy_str = ", ".join(TAXONOMY)
    frames_str = " -> ".join(evidence["frames"]) if evidence["frames"] else "(none extracted)"

    return f"""You are performing a FIRST-PASS, human-to-review triage for a fuzz-found crasher.
You are given ONLY deterministic evidence extracted from the replay output.

POLICY BOUNDARY (do not override): This triage note is for human review only.
State uncertainty honestly. Never produce a note that reads as a final verdict.

DETERMINISTIC EVIDENCE:
  crash_class: {evidence['crash_class']}
  crash_subtype: {evidence['crash_subtype']}
  module: {evidence['module']}
  scope: {evidence['scope']}
  record_class: {evidence['record_class']}
  fuzz_function: {evidence['fuzz_func']}
  call_frames: {frames_str}
  evidence_quality: {evidence['quality']}
  is_parser_surface: {evidence['is_parser_surface']}
  is_auth_surface: {evidence['is_auth_surface']}
  first_failing_line: {evidence['first_failing_line']}

REGISTRY CLASS TAXONOMY (pick the closest match for root_cause_class; if none fits
exactly, use the nearest existing class — do not invent a new class name):
{taxonomy_str}

For attacker_control, consider: can an external/unauthenticated actor supply the input
that triggers this crash?  Use 'yes' only when the fuzz function name, module path or
frames clearly indicate a public parsing or network-facing surface.  Use 'partial' when
it depends on some prior step (e.g. a registered user can reach it but not anonymous).
Use 'unknown' when the evidence is insufficient.

For trust_boundary: does the panic / defect occur before or after an authz/authn check?
Check whether is_auth_surface is true and whether the frames precede any auth step.
Use 'n/a' for defects in standalone libraries with no auth concept.

For privilege_required: none = any unauthenticated caller; authenticated = any logged-in
user; admin = admin or privileged role required; unknown = cannot determine.

Respond with ONLY a valid JSON object (no markdown fences, no extra text):
{{
  "root_cause_class": "...",
  "attacker_control": "yes|no|partial|unknown",
  "trust_boundary": "before-auth|after-auth|n/a|unknown",
  "privilege_required": "none|authenticated|admin|unknown",
  "note": "<1-3 sentences citing the deterministic evidence; end with 'Human review required.'>",
  "evidence_basis": ["<item1>", "<item2>"]
}}

Constraints:
1. Use ONLY the deterministic evidence supplied above. Do not invent facts.
2. If a field cannot be determined from the evidence, use "unknown".
3. The note must cite crash_class, frames (if any) and module explicitly.
4. evidence_basis lists the specific evidence items that informed your answer.
5. Never claim a vulnerability is definitely exploitable without stack evidence.
"""


def reason_about_triage(record, evidence, model=None):
    """Stage 2: call the Anthropic Messages API and return a structured triage_note dict.

    If ANTHROPIC_API_KEY is not set, returns a triage_note with status 'skipped'.
    On network/API errors: returns a triage_note with status 'error' (never raises).
    """
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        return _skipped_note("ANTHROPIC_API_KEY not set")

    model = model or os.environ.get("FZ_TRIAGE_MODEL", _DEFAULT_MODEL)
    prompt = build_prompt(record, evidence)

    payload = json.dumps({
        "model": model,
        "max_tokens": 512,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()

    req = urllib.request.Request(
        _ANTHROPIC_URL,
        data=payload,
        headers={
            "x-api-key": api_key,
            "anthropic-version": _API_VERSION,
            "content-type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = json.loads(resp.read().decode())
        text = body["content"][0]["text"].strip()
        # Strip markdown fences if the model added them despite instructions
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
        result = json.loads(text)
    except urllib.error.HTTPError as e:
        return _error_note("HTTP %d: %s" % (e.code, e.reason))
    except (KeyError, json.JSONDecodeError, urllib.error.URLError) as e:
        return _error_note(type(e).__name__ + ": " + str(e)[:80])

    # Stamp policy fields (never let the LLM override these)
    result["generated_by"] = GENERATED_BY
    result["policy"] = POLICY_NOTE
    result["model"] = model
    return result


def _skipped_note(reason):
    return {
        "generated_by": GENERATED_BY, "policy": POLICY_NOTE,
        "status": "skipped", "reason": reason,
    }


def _error_note(reason):
    return {
        "generated_by": GENERATED_BY, "policy": POLICY_NOTE,
        "status": "error", "reason": reason,
    }


# ---------------------------------------------------------------------------
# Public entry point (called from fz_intake)
# ---------------------------------------------------------------------------

def triage(record, replay_outputs, fuzz_func=None):
    """Run Stage 1 (gather_evidence) then Stage 2 (reason_about_triage).

    Returns (triage_note dict, one-line summary string).
    Never raises; on failure returns an error note with a summary line.
    """
    ev = gather_evidence(record, replay_outputs, fuzz_func=fuzz_func)
    note = reason_about_triage(record, ev)
    status = note.get("status", "ok")
    if status == "skipped":
        line = "triage     %s skipped (%s)" % (record.get("id", "?"), note.get("reason", ""))
    elif status == "error":
        line = "triage     %s error (%s)" % (record.get("id", "?"), note.get("reason", ""))
    else:
        line = "triage     %s class=%s attacker_control=%s trust_boundary=%s privilege=%s" % (
            record.get("id", "?"),
            note.get("root_cause_class", "?"),
            note.get("attacker_control", "?"),
            note.get("trust_boundary", "?"),
            note.get("privilege_required", "?"),
        )
    return note, line
