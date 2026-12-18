# pve01 launch gate v2

`ops/pve01/gate-v2.sh` replaces `/mnt/data/wave8/gate.sh`. ENG-TELEM-2 step T4: the gate and
`crbx-fz record` read the host the same way (table "Host sources" in
`docs/design/2026-12-11-run-telemetry-schema.md`). **The repository does not deploy it; the owner copies it.**

## Deploy (owner, pve01)

    cd /mnt/data/wave8
    cp gate.sh gate.sh.old                       # keep the old one
    cp REPO/ops/pve01/gate-v2.sh gate.sh.new
    ./gate.sh.new; ./gate.sh.old                 # compare the two outputs once, both take about 16 s
    mv gate.sh.new gate.sh && chmod +x gate.sh

Needs only bash and coreutils. Do not set `GATE_ROOT` or `GATE_SLEEP` in the environment of the
launcher: `GATE_ROOT` makes the gate read a fake host (it prints a warning on stderr) and
`GATE_SLEEP=0` shortens the temperature window.

## Roll back

    cd /mnt/data/wave8 && cp gate.sh.old gate.sh

## What changed

- Reads `/proc` and `/sys` itself; no `free`, `df -BG`, `awk`, `pgrep`, `sort`.
- Temperature: highest of all CPU sensors (`coretemp`, `k10temp`, `zenpower`, `cpu_thermal`) and of
  the old `hwmon2/temp1_input`, per reading. Never lower than v1; survives `hwmon` renumbering.
- Whatever cannot be read or parsed denies, with a reason: `temp_unreadable`, `load_unreadable`,
  `mem_unreadable`, `shm_unreadable`. **v1 allowed when the temperature file was missing**
  (empty value counted as 0; bash printed arithmetic errors and the line `temp_avg=0C temp_max=C`).
- `shm_free` is rounded down (v1: `df -BG` rounds up), so 3.5 GiB free is `3G` and denies; v1 said `4G` and allowed.
- Unreadable pressure file: `cpu_psi60=n/a` (v1: empty). Still does not decide.
- `?` replaces a number that could not be read, in the output line.
- `pd2_procs` is still the `pct exec 270 ...` count when `pct` exists, else 0.

## What did not change

Thresholds (`temp_avg>=86`, `temp_max>=90`, `load5>=6`, `mem<12G`, `shm_free<4G`, `dev_sessions>=3`),
the line of numbers, `GATE=ALLOW` / `GATE=DENY ( reasons )`, the order of reasons, the 8 s between
readings, exit status 0 in both cases.

## Tests

`ops/pve01/test-gate-v2.sh` (bash, Linux and macOS; no bats): 32 checks on fixtures, each
threshold just below and just at the limit, missing/garbage temperature, unreadable pressure,
dev session count, and the same fixtures through `ops/pve01/gate-v1.sh` (a copy of the old gate with
paths redirected and stubs for `free`, `df`, `pgrep`): v2 must equal v1 on every case not marked
"stricter", and may never allow what v1 denies. `go test ./telemetry -run SharedFixture` reads the same
`engine/telemetry/testdata/host/basic` for the sampler.

Not verified: the real `/proc` and `/sys` of pve01, the stubs standing in for `free`/`df`/`pgrep`
(equal to the real tools only as far as checked by hand on this host), `pct`, the 8 s timing.
First real run is the comparison in "Deploy".
