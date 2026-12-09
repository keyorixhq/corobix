#!/usr/bin/env python3
"""Process one mutant end-to-end (stage1, then stage2/3 if warranted).
Resumable: writes a done-marker + result file per mutant; skips if already done.

Usage: process_one.py <repo_name> <repo_base> <results_dir> <json_line>
"""
import sys
import os
import json
import time
import hashlib
import subprocess

MUT_HOME = os.environ.get("MUT_HOME", os.path.dirname(os.path.abspath(__file__)))
RUN_MUTANT = os.path.join(MUT_HOME, "run_mutant.sh")


def main():
    repo, base, results_dir = sys.argv[1], sys.argv[2], sys.argv[3]
    m = json.loads(sys.argv[4])
    file, line, op, pkg = m["file"], m["line"], m["op"], m["pkg"]
    targets = m.get("targets", [])
    has_cov = m.get("has_coverage", False)

    mid = hashlib.sha1(f"{repo}|{file}|{line}|{op}".encode()).hexdigest()[:16]
    done_marker = f"{results_dir}/done/{mid}"
    result_file = f"{results_dir}/rows/{mid}.csv"
    if os.path.exists(done_marker):
        return

    workdir = f"{results_dir}/work/{mid}"
    os.makedirs(workdir, exist_ok=True)
    os.makedirs(f"{results_dir}/done", exist_ok=True)
    os.makedirs(f"{results_dir}/rows", exist_ok=True)

    t0 = time.time()
    r1 = subprocess.run([RUN_MUTANT, base, file, str(line), op, pkg, "stage1", workdir],
                         capture_output=True, text=True)
    stage1_out = r1.stdout.strip().splitlines()[-1] if r1.stdout.strip() else "ERROR"
    t1 = time.time()

    # killed_by: coarse category used for kill-rate counting. timeout_stage{1,2,3}
    # counts as DETECTED ("timeout") since the mutation observably changed behavior
    # (a hang/blowup), even though no assertion literally failed -- it is not left
    # in a neither-killed-nor-survived limbo. raw_status keeps the precise detail
    # (which stage timed out) for the CSV/triage.
    killed_by = None
    raw_status = None
    compiled = "yes"
    if stage1_out == "NOT_APPLICABLE":
        compiled = "n/a"
        killed_by = "not_applicable"
        raw_status = "not_applicable"
    elif stage1_out == "BUILD_FAIL":
        compiled = "no"
        killed_by = "build_fail"
        raw_status = "build_fail"
    elif stage1_out == "TIMEOUT":
        killed_by = "timeout"
        raw_status = "timeout_stage1"
    elif stage1_out == "KILLED":
        killed_by = "tests"
        raw_status = "tests"
    elif stage1_out == "SURVIVED":
        if not has_cov:
            killed_by = "survived_no_fuzz_coverage"
            raw_status = "survived_no_fuzz_coverage"
        else:
            # proceed to stage2 (seed corpora of mapped targets)
            workdir2 = f"{results_dir}/work/{mid}_s2"
            os.makedirs(workdir2, exist_ok=True)
            r2 = subprocess.run([RUN_MUTANT, base, file, str(line), op, pkg, "stage2", workdir2] + targets,
                                 capture_output=True, text=True)
            s2_out = r2.stdout.strip().splitlines()[-1] if r2.stdout.strip() else "ERROR"
            if s2_out == "KILLED":
                killed_by = "seed"
                raw_status = "seed"
            elif s2_out == "TIMEOUT":
                killed_by = "timeout"
                raw_status = "timeout_stage2"
            elif s2_out in ("SURVIVED",):
                # proceed to stage3 (timed fuzz)
                workdir3 = f"{results_dir}/work/{mid}_s3"
                os.makedirs(workdir3, exist_ok=True)
                r3 = subprocess.run([RUN_MUTANT, base, file, str(line), op, pkg, "stage3", workdir3] + targets,
                                     capture_output=True, text=True)
                s3_out = r3.stdout.strip().splitlines()[-1] if r3.stdout.strip() else "ERROR"
                if s3_out == "KILLED":
                    killed_by = f"fuzz:{'+'.join(targets)}"
                    raw_status = killed_by
                elif s3_out == "TIMEOUT":
                    killed_by = "timeout"
                    raw_status = "timeout_stage3"
                else:
                    killed_by = "survived"
                    raw_status = "survived"
            else:
                killed_by = f"error_stage2:{s2_out}"
                raw_status = killed_by
    else:
        killed_by = f"error_stage1:{stage1_out}"
        raw_status = killed_by

    t2 = time.time()
    seconds = round(t2 - t0, 1)

    diff_hash = hashlib.sha1(f"{file}:{line}:{op}".encode()).hexdigest()[:10]
    row = f'"{repo}","{pkg}","{file}:{line}","{op}","{diff_hash}","{compiled}","{killed_by}",{seconds},"{raw_status}"\n'
    with open(result_file, "w") as f:
        f.write(row)

    # cleanup heavy workdirs to save disk, keep only logs on failure paths we might want
    subprocess.run(["rm", "-rf", workdir], check=False)
    subprocess.run(["rm", "-rf", f"{results_dir}/work/{mid}_s2"], check=False)
    subprocess.run(["rm", "-rf", f"{results_dir}/work/{mid}_s3"], check=False)

    with open(done_marker, "w") as f:
        f.write("done\n")


if __name__ == "__main__":
    main()
