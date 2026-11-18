#!/usr/bin/env python3
"""Generate corobix's public STATS.md from the private findings registry.

Scope is deliberately narrow: only scope in {upstream, third-party} —
i.e. bugs found in OTHER PEOPLE'S open-source dependencies. Findings whose
scope is first-party/product (Keyorix's or DashDiag's own code) are never
included here, by design (see docs/g80 note / Andrei's 2026-11-18 decision:
no customers yet, product unfinished, nothing to say publicly about that
side of the registry yet). If that decision changes, add the new scope
value to INCLUDE_SCOPES below — do not silently widen this by accident.

Run from anywhere; writes ../corobix/STATS.md relative to this registry.
A class value not present in CLASS_BUCKETS raises instead of being silently
dropped or miscounted, so a new finding category forces a conscious choice
about where it belongs rather than skewing the public numbers quietly.
"""
import json
import glob
import os
import subprocess
import sys
import collections
import datetime

GITHUB_REPO = "keyorixhq/corobix"
# This is the WHOLE About text, owned by this script — it overwrites
# GitHub's description field every run. If you want to change the
# architecture blurb, edit ABOUT_PREFIX here, not on GitHub directly:
# a manual edit there will be clobbered on the next run.
ABOUT_PREFIX = (
    "AI-guided Go security platform: SAST-directed fuzz-harness targeting, "
    "DAST-confirmed reachability, gomu-based mutation testing and one "
    "shared findings registry — turning raw scanner alerts into "
    "reproduced, verified bugs."
)

INCLUDE_SCOPES = {"upstream", "third-party"}
EXCLUDE_DISPOSITIONS = {"duplicate"}  # dedup noise, not a distinct finding

CLASS_BUCKETS = {
    # Crashes & panics
    "panic-parser": "Crashes & panics",
    "panic-nil-deref": "Crashes & panics",
    "panic-index-slice-out-of-range": "Crashes & panics",
    "panic-dos": "Crashes & panics",
    "panic-oob": "Crashes & panics",
    "panic+crypto-oracle": "Crashes & panics",
    "panic-malicious-server": "Crashes & panics",
    "panic+dos-memory-malicious-server": "Crashes & panics",
    "unrecovered-driver-panic": "Crashes & panics",
    # Resource exhaustion / DoS
    "algorithmic-complexity": "Resource exhaustion / DoS",
    "unbounded-recursion": "Resource exhaustion / DoS",
    "memory-amplification": "Resource exhaustion / DoS",
    "dos-memory": "Resource exhaustion / DoS",
    "unbounded-prealloc": "Resource exhaustion / DoS",
    "arithmetic-overflow": "Resource exhaustion / DoS",
    "layout-property-violation": "Resource exhaustion / DoS",
    # Differential / logic / protocol-contract mismatches
    "parser-differential": "Differential / logic / contract mismatches",
    "roundtrip-mismatch": "Differential / logic / contract mismatches",
    "matcher-differential": "Differential / logic / contract mismatches",
    "functional-bug": "Differential / logic / contract mismatches",
    "logic-differential": "Differential / logic / contract mismatches",
    "validation-gap": "Differential / logic / contract mismatches",
    "oracle": "Differential / logic / contract mismatches",
    "protocol-reply-misread": "Differential / logic / contract mismatches",
    "logic-validation": "Differential / logic / contract mismatches",
    "api-inconsistency": "Differential / logic / contract mismatches",
    "api-behaviour-2xx-accepted": "Differential / logic / contract mismatches",
    "nondeterminism-partial-mutation-on-error": "Differential / logic / contract mismatches",
    "lenient-decoding": "Differential / logic / contract mismatches",
    "wire-contract-mismatch": "Differential / logic / contract mismatches",
    "codec-asymmetry": "Differential / logic / contract mismatches",
    "input-validation": "Differential / logic / contract mismatches",
    # Injection / info-leak
    "terminal-escape-injection": "Injection / info-leak",
    "error-text-echo": "Injection / info-leak",
}

SEVERITY_ORDER = ["high", "moderate", "low", "informational"]
SEVERITY_NORMALIZE = {
    "high": "high",
    "moderate": "moderate",
    "medium": "moderate",
    "low-medium": "moderate",
    "low": "low",
    "info": "informational",
    "informational": "informational",
    "none": "informational",
    "unrated": "informational",
}


def load_findings(registry_dir):
    out = []
    for f in sorted(glob.glob(os.path.join(registry_dir, "findings", "*.json"))):
        with open(f) as fh:
            out.append(json.load(fh))
    return out


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    findings = load_findings(here)

    scoped = [
        d for d in findings
        if d.get("scope") in INCLUDE_SCOPES
        and d.get("disposition") not in EXCLUDE_DISPOSITIONS
    ]

    sev_counts = collections.Counter()
    bucket_counts = collections.Counter()
    modules = set()
    module_counts = collections.Counter()
    public_examples = []
    unmapped_classes = set()

    for d in scoped:
        modules.add(d.get("module"))
        module_counts[d.get("module")] += 1
        raw_sev = (d.get("severity") or "").lower() or "unrated"
        norm_sev = SEVERITY_NORMALIZE.get(raw_sev)
        if norm_sev is None:
            print(f"ERROR: unknown severity '{raw_sev}' on {d['id']}", file=sys.stderr)
            sys.exit(1)
        sev_counts[norm_sev] += 1

        cls = d.get("class")
        bucket = CLASS_BUCKETS.get(cls)
        if bucket is None:
            unmapped_classes.add(cls)
            continue
        bucket_counts[bucket] += 1

        for a in d.get("advisory") or []:
            if a.get("visibility") == "public":
                public_examples.append({
                    "id": d["id"],
                    "module": d.get("module"),
                    "title": d.get("title"),
                    "url": a.get("url"),
                })

    if unmapped_classes:
        print(
            "ERROR: these 'class' values have no bucket in CLASS_BUCKETS — "
            "add them deliberately, don't let them vanish from the count:\n  "
            + "\n  ".join(sorted(unmapped_classes)),
            file=sys.stderr,
        )
        sys.exit(1)

    total = len(scoped)
    # Prose-facing date: "18 November 2026", not ISO — unambiguous either
    # side of the Atlantic and the format European readers actually expect
    # in running text. File names / changelog entries elsewhere stay ISO
    # on purpose (lexicographic sort); this is the one spot meant to be read,
    # not sorted.
    today = datetime.date.today().strftime("%-d %B %Y")

    lines = []
    lines.append("# Findings")
    lines.append("")
    lines.append(
        "*Auto-generated from an internal findings registry by "
        "`registry/gen_public_stats.py` — don't hand-edit. "
        f"Last regenerated {today}.*"
    )
    lines.append("")
    lines.append(
        f"As of {today}, continuous fuzzing runs built on this runner have "
        f"produced **{total} confirmed findings** across **{len(modules)} "
        "open-source Go dependencies** — crypto/auth libraries, cloud SDKs, "
        "database drivers, parsers, and more."
    )
    lines.append("")
    lines.append(
        "**Scope note:** these numbers cover fuzzing of third-party/"
        "open-source dependencies only. Findings inside first-party product "
        "code are tracked separately in a private registry and are not "
        "included here."
    )
    lines.append("")
    lines.append(
        "**Disclosure policy:** every finding here is handled under "
        "coordinated disclosure with the upstream maintainer — reported "
        "privately first, named individually only once a fix has shipped "
        "and the maintainer's own advisory is public (see \"Publicly "
        "disclosed\" below for those). Aggregate counts and categories are "
        "safe to publish for everything else; specific reproduction "
        "details, PoCs and affected-version ranges are withheld until each "
        "embargo lifts. This page is regenerated monthly, so entries move "
        "from the aggregate counts into the named list as embargoes expire "
        "and fixes land — it is not a static snapshot."
    )
    lines.append("")
    lines.append("## By severity")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in SEVERITY_ORDER:
        label = sev.capitalize() if sev != "informational" else "Informational"
        lines.append(f"| {label} | {sev_counts.get(sev, 0)} |")
    lines.append("")
    lines.append("## By category")
    lines.append("")
    lines.append("| Category | Count |")
    lines.append("|---|---|")
    for bucket, count in bucket_counts.most_common():
        lines.append(f"| {bucket} | {count} |")
    lines.append("")
    lines.append("## Dependencies covered so far")
    lines.append("")
    lines.append(
        f"{len(modules)} open-source Go modules, spanning crypto/auth, "
        "cloud SDKs, database drivers, and parsers/codecs:"
    )
    lines.append("")
    lines.append("| Module | Findings |")
    lines.append("|---|---|")
    for mod, count in sorted(module_counts.items(), key=lambda kv: kv[0].lower()):
        lines.append(f"| `{mod}` | {count} |")
    lines.append("")
    lines.append("## Publicly disclosed (sample)")
    lines.append("")
    lines.append(
        "Most findings are still inside a responsible-disclosure window "
        "with the upstream maintainer and aren't named individually until a "
        "fix has shipped and the advisory is public. These already are:"
    )
    lines.append("")
    for e in public_examples:
        lines.append(f"- **{e['module']}** — {e['title']} — [{e['id']}]({e['url']})")
    lines.append("")

    vuln_total = sum(1 for d in scoped if d.get("security") is True)
    defect_total = total - vuln_total

    corobix_dir = os.path.abspath(os.path.join(here, "..", "..", "corobix"))
    readme_path = os.path.join(corobix_dir, "README.md")
    if os.path.exists(readme_path):
        with open(readme_path) as fh:
            readme = fh.read()
        begin = "<!-- STATS:BEGIN (auto-updated by registry/gen_public_stats.py — don't hand-edit) -->"
        end = "<!-- STATS:END -->"
        bi, ei = readme.find(begin), readme.find(end)
        if bi == -1 or ei == -1:
            print("WARNING: STATS markers not found in README.md -- skipping README update", file=sys.stderr)
        else:
            block = (
                begin + "\n"
                f"**So far: {vuln_total} vulnerabilities + {defect_total} other defects found "
                f"across {len(modules)} open-source Go libraries** via continuous fuzzing — "
                "see [`STATS.md`](STATS.md) for the breakdown by severity and category, and "
                "links to the ones already publicly disclosed. Regenerated periodically from "
                "an internal registry.\n"
                + end
            )
            readme = readme[:bi] + block + readme[ei + len(end):]
            with open(readme_path, "w") as fh:
                fh.write(readme)
            print(f"updated README.md stats block ({vuln_total} vuln / {defect_total} defects / {len(modules)} libs)")

    about_text = (
        f"{ABOUT_PREFIX} So far: {vuln_total} vulns + {defect_total} "
        f"defects found across {len(modules)} open-source Go libs."
    )
    if len(about_text) > 350:
        print(
            f"WARNING: About text is {len(about_text)} chars, over GitHub's "
            "350-char limit — trimming ABOUT_PREFIX or shortening the "
            "stats tail needed; skipping the gh repo edit call.",
            file=sys.stderr,
        )
    else:
        try:
            subprocess.run(
                ["gh", "repo", "edit", GITHUB_REPO, "--description", about_text],
                check=True, capture_output=True, text=True,
            )
            print(f"updated GitHub About for {GITHUB_REPO} ({len(about_text)} chars)")
        except FileNotFoundError:
            print("WARNING: gh CLI not found — skipping GitHub About update "
                  "(README.md and STATS.md were still updated).", file=sys.stderr)
        except subprocess.CalledProcessError as e:
            print(f"WARNING: gh repo edit failed: {e.stderr.strip()} — "
                  "About was NOT updated (README.md and STATS.md were).",
                  file=sys.stderr)

    out_path = os.path.join(here, "..", "..", "corobix", "STATS.md")
    out_path = os.path.abspath(out_path)
    with open(out_path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"wrote {out_path} ({total} findings, {len(modules)} modules, "
          f"{len(public_examples)} public examples)")


if __name__ == "__main__":
    main()
