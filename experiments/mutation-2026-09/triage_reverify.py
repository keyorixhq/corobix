#!/usr/bin/env python3
"""Final serial triage pass (K=1, quiet rig): re-run every mutant whose
killed_by is survived*, timeout, or error_*, alone. Records the original AND
re-verified result in separate columns (triage_csv) and writes a human summary
(summary.md) that uses the re-verified value for triaged rows and the
original value for everything else.

internal/netutil stage-1 timeouts get a dedicated sub-pass: rerun solo with a
120s stage-1 budget (4x the normal 30s) via STAGE1_TIMEOUT_OVERRIDE. If stage1
itself still doesn't resolve in 120s, that's classified a possible
mutant-induced hang; if it resolves under 120s, that's classified a slow test
suite (the normal 30s budget was just too tight), regardless of what the
mutant's ultimate category turns out to be.

usage: triage_reverify.py <merged_csv> <manifest_jsonl> <repo> <ref_base_local>
                           <remote_host> <ref_base_remote> <triage_csv_out>
                           <summary_md_out> <netutil_diag_log_out>
"""
import sys
import os
import re
import json
import hashlib
import subprocess
import tempfile
import shutil

MUT_HOME = os.environ.get("MUT_HOME", os.path.dirname(os.path.abspath(__file__)))
REMOTE_USER = os.environ.get("MUT_REMOTE_USER", os.environ.get("USER", ""))
REMOTE_HOME = os.environ.get("MUT_REMOTE_HOME", "~/mut-work")
import time

ROW_RE = re.compile(r'^"([^"]*)","([^"]*)","([^"]*)","([^"]*)","([^"]*)","([^"]*)","([^"]*)",([\d.]+),"([^"]*)"\s*$')


def mid_of(repo, file, line, op):
    return hashlib.sha1(f"{repo}|{file}|{line}|{op}".encode()).hexdigest()[:16]


def parse_row(line):
    m = ROW_RE.match(line)
    if not m:
        return None
    repo, pkg, fileline, op, diffh, compiled, killed_by, seconds, raw = m.groups()
    file, _, ln = fileline.rpartition(":")
    return dict(repo=repo, pkg=pkg, file=file, line=ln, op=op, diff_hash=diffh,
                compiled=compiled, killed_by=killed_by, seconds=seconds, raw=raw)


def is_triage_candidate(killed_by):
    return killed_by.startswith("survived") or killed_by == "timeout" or killed_by.startswith("error_")


def load1(cmd_prefix):
    try:
        out = subprocess.run(cmd_prefix + ["uptime"], capture_output=True, text=True, timeout=15).stdout
        part = out.split("load average:")[1].strip()
        return float(part.split(",")[0])
    except Exception:
        return 999.0


def run_driver_solo(repo, ref_local, dash_host, ref_remote, use_remote, manifest_lines, label, extra_env=None):
    """Run driver.sh K=1 on the chosen rig for exactly these manifest lines.
    Returns dict: mid -> (row_string, killed_by)."""
    if not manifest_lines:
        return {}
    work_dir = tempfile.mkdtemp(prefix=f"{label}_")
    tmp_manifest = os.path.join(work_dir, f"{label}_manifest.jsonl")
    with open(tmp_manifest, "w") as f:
        for ml in manifest_lines:
            f.write(ml + "\n")
    results_dir_name = f"{label}_results_{int(time.time())}"

    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)

    if use_remote:
        remote_manifest = f"{REMOTE_HOME}/{os.path.basename(tmp_manifest)}"
        remote_results = f"{REMOTE_HOME}/{results_dir_name}"
        subprocess.run(["scp", "-o", "ConnectTimeout=10", tmp_manifest,
                         f"{REMOTE_USER}@{dash_host}:{remote_manifest}"], check=True)
        env_prefix = "".join(f"{k}={v} " for k, v in (extra_env or {}).items())
        subprocess.run(["ssh", "-o", "ConnectTimeout=10", f"{REMOTE_USER}@{dash_host}",
                         f"{env_prefix}bash {REMOTE_HOME}/driver.sh {repo} {ref_remote} "
                         f"{remote_manifest} {remote_results} 1"], check=True)
        rows_local = os.path.join(work_dir, "rows")
        os.makedirs(rows_local, exist_ok=True)
        subprocess.run(["scp", "-o", "ConnectTimeout=10", "-r",
                         f"{REMOTE_USER}@{dash_host}:{remote_results}/rows/.", rows_local], check=False)
        subprocess.run(["ssh", "-o", "ConnectTimeout=10", f"{REMOTE_USER}@{dash_host}",
                         f"rm -rf {remote_results} {remote_manifest}"], check=False)
    else:
        local_results = os.path.join(MUT_HOME, results_dir_name)
        subprocess.run(["bash", os.path.join(MUT_HOME, "driver.sh"), repo, ref_local, tmp_manifest,
                         local_results, "1"], check=True, env=env)
        rows_local = os.path.join(local_results, "rows")

    new_by_mid = {}
    if os.path.isdir(rows_local):
        for fn in os.listdir(rows_local):
            if not fn.endswith(".csv"):
                continue
            mid = fn[:-4]
            with open(os.path.join(rows_local, fn)) as f:
                row = f.read().strip()
            m = ROW_RE.match(row)
            if m:
                new_by_mid[mid] = (row, m.group(7), m.group(9))  # row, killed_by, raw_status

    shutil.rmtree(work_dir, ignore_errors=True)
    if not use_remote:
        shutil.rmtree(local_results, ignore_errors=True)
    return new_by_mid


def main():
    if len(sys.argv) != 10:
        print("usage: triage_reverify.py <merged_csv> <manifest_jsonl> <repo> <ref_base_local> "
              "<remote_host> <ref_base_remote> <triage_csv_out> <summary_md_out> "
              "<netutil_diag_log_out>", file=sys.stderr)
        sys.exit(2)
    (merged_csv, manifest_path, repo, ref_local, dash_host, ref_remote,
     triage_csv_out, summary_md_out, netutil_diag_out) = sys.argv[1:10]

    with open(merged_csv) as f:
        lines = [l.rstrip("\n") for l in f if l.strip()]

    parsed = [parse_row(l) for l in lines]

    manifest_by_mid = {}
    with open(manifest_path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            m = json.loads(line)
            mid = mid_of(repo, m["file"], m["line"], m["op"])
            manifest_by_mid[mid] = line

    general_group = []   # (idx, mid, manifest_line, parsed)
    netutil_group = []   # (idx, mid, manifest_line, parsed)
    missing = 0
    for idx, p in enumerate(parsed):
        if p is None or not is_triage_candidate(p["killed_by"]):
            continue
        mid = mid_of(p["repo"], p["file"], int(p["line"]), p["op"])
        ml = manifest_by_mid.get(mid)
        if ml is None:
            missing += 1
            continue
        if p["pkg"] == "internal/netutil" and p["killed_by"] == "timeout" and p["raw"] == "timeout_stage1":
            netutil_group.append((idx, mid, ml, p))
        else:
            general_group.append((idx, mid, ml, p))

    if not general_group and not netutil_group:
        with open(summary_md_out, "w") as f:
            f.write("# Mutation campaign summary\n\nNo triage candidates (no survived*/timeout/error_* rows).\n")
        with open(triage_csv_out, "w") as f:
            pass
        with open(netutil_diag_out, "w") as f:
            f.write("no netutil stage-1 timeouts to diagnose\n")
        print("triage_candidates=0")
        return

    local_load = load1([])
    remote_load = load1(["ssh", "-o", "ConnectTimeout=10", f"{REMOTE_USER}@{dash_host}"])
    use_remote = remote_load < local_load
    rig_desc = f"remote rig ({dash_host})" if use_remote else "local rig"

    general_results = run_driver_solo(
        repo, ref_local, dash_host, ref_remote, use_remote,
        [ml for _, _, ml, _ in general_group], "triage_general")

    netutil_results = run_driver_solo(
        repo, ref_local, dash_host, ref_remote, use_remote,
        [ml for _, _, ml, _ in netutil_group], "triage_netutil",
        extra_env={"STAGE1_TIMEOUT_OVERRIDE": "120"})

    triage_rows = []  # dicts with orig_* and reverified_* fields + note
    netutil_diag_lines = [
        f"netutil stage-1 timeout diagnostic run on {rig_desc} at "
        f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} (120s budget vs normal 30s)\n"
    ]
    slow_count = 0
    hang_count = 0

    def apply_group(group, results, group_name):
        for idx, mid, ml, p in group:
            if mid in results:
                new_row, new_killed_by, new_raw = results[mid]
            else:
                new_killed_by, new_raw = p["killed_by"], p["raw"] + ":not_found_in_rerun"
            note = ""
            if group_name == "netutil":
                nonlocal slow_count, hang_count
                if new_raw == "timeout_stage1":
                    note = "netutil-stage1-diagnostic(120s): possible mutant-induced hang " \
                           "(did not resolve even at 120s, 4x the normal 30s budget)"
                    hang_count += 1
                else:
                    note = f"netutil-stage1-diagnostic(120s): slow test suite " \
                           f"(resolved within 120s -> {new_killed_by}; normal 30s budget was too tight)"
                    slow_count += 1
                netutil_diag_lines.append(f"  {p['file']}:{p['line']} op={p['op']}: {note}\n")
            triage_rows.append(dict(
                repo=p["repo"], pkg=p["pkg"], file=p["file"], line=p["line"], op=p["op"],
                diff_hash=p["diff_hash"], compiled=p["compiled"],
                orig_killed_by=p["killed_by"], orig_raw=p["raw"], orig_seconds=p["seconds"],
                reverified_killed_by=new_killed_by, reverified_raw=new_raw,
                reverified_seconds="" if mid not in results else "",
                idx=idx, note=note,
            ))
            # keep the exact reverified seconds if we have the full new row
            if mid in results:
                m2 = ROW_RE.match(results[mid][0])
                if m2:
                    triage_rows[-1]["reverified_seconds"] = m2.group(8)

    apply_group(general_group, general_results, "general")
    apply_group(netutil_group, netutil_results, "netutil")

    with open(triage_csv_out, "w") as f:
        for r in triage_rows:
            f.write(
                f'"{r["repo"]}","{r["pkg"]}","{r["file"]}:{r["line"]}","{r["op"]}","{r["diff_hash"]}",'
                f'"{r["compiled"]}","{r["orig_killed_by"]}","{r["orig_raw"]}",{r["orig_seconds"]},'
                f'"{r["reverified_killed_by"]}","{r["reverified_raw"]}",{r["reverified_seconds"] or 0},'
                f'"{r["note"]}"\n'
            )

    with open(netutil_diag_out, "w") as f:
        if len(netutil_diag_lines) == 1:
            f.write("no netutil stage-1 timeouts to diagnose\n")
        else:
            f.writelines(netutil_diag_lines)
            f.write(f"\ntotal={len(netutil_group)} slow_test_suite={slow_count} "
                    f"possible_mutant_induced_hang={hang_count}\n")

    # final categories: reverified for triage rows, original for everything else
    final_by_idx = {r["idx"]: r["reverified_killed_by"] for r in triage_rows}
    from collections import Counter
    cat_counts = Counter()
    for idx, p in enumerate(parsed):
        if p is None:
            continue
        final = final_by_idx.get(idx, p["killed_by"])
        if final.startswith("fuzz:"):
            final = "fuzz"
        elif final.startswith("error_"):
            final = "error"
        cat_counts[final] += 1

    total = sum(cat_counts.values())
    not_applicable = cat_counts.get("not_applicable", 0)
    build_fail = cat_counts.get("build_fail", 0)
    survived = cat_counts.get("survived", 0) + cat_counts.get("survived_no_fuzz_coverage", 0)
    applicable = total - not_applicable - build_fail
    detected = applicable - survived
    efficacy = (detected / applicable * 100) if applicable > 0 else 0.0

    flipped = [r for r in triage_rows if r["reverified_killed_by"] != r["orig_killed_by"]]

    with open(summary_md_out, "w") as f:
        f.write("# Mutation campaign summary (final triage applied)\n\n")
        f.write(f"Generated: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n\n")
        f.write(f"Total mutants: {total}\n")
        f.write(f"Applicable (excludes not_applicable/build_fail): {applicable}\n")
        f.write(f"Detected (killed, including confirmed timeout): {detected}\n")
        f.write(f"Survived: {survived}\n")
        f.write(f"Test efficacy: {efficacy:.1f}%\n\n")
        f.write("## Final category breakdown (reverified value used for triaged rows)\n\n")
        for cat, n in sorted(cat_counts.items(), key=lambda kv: -kv[1]):
            f.write(f"- {cat}: {n}\n")
        f.write(f"\n## Triage pass\n\n")
        f.write(f"Candidates re-run (survived*/timeout/error_*): {len(triage_rows)} "
                f"(general: {len(general_group)}, netutil-stage1-diagnostic: {len(netutil_group)}, "
                f"missing_from_manifest: {missing})\n")
        f.write(f"Flipped to a different category on re-verification: {len(flipped)}\n")
        f.write(f"Re-run on: {rig_desc} (quieter of the two rigs at triage time), K=1, GOMAXPROCS=2\n\n")
        if flipped:
            f.write("### Flips\n\n")
            for r in flipped:
                f.write(f"- {r['file']}:{r['line']} op={r['op']}: "
                        f"{r['orig_killed_by']} -> {r['reverified_killed_by']}\n")
        f.write(f"\n## netutil stage-1 timeout diagnostic\n\n")
        f.write(f"Checked: {len(netutil_group)}, slow test suite: {slow_count}, "
                f"possible mutant-induced hang: {hang_count}\n")
        f.write(f"Detail: {netutil_diag_out}\n")

    print(f"triage_candidates={len(triage_rows)} flipped={len(flipped)} "
          f"missing_from_manifest={missing} netutil_checked={len(netutil_group)} "
          f"netutil_slow={slow_count} netutil_hang={hang_count} rig={rig_desc}")


if __name__ == "__main__":
    main()
