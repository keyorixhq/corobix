# Run telemetry, schema 1 (ENG-TELEM-2)

One directory per run, the same on every rig. Written by package `engine/telemetry`
(`crbx-fz record`, `plant --telemetry`, `health --telemetry`). Any file may be absent.

| file | what | written by |
|---|---|---|
| `manifest.json` | the machine and the run | `record`, at start and again at end |
| `host.jsonl` | one line per sample of the host | `record`, Linux only |
| `events.jsonl` | what the run was doing | `record` (from `CRBX_EVENTS`), `plant`, `health` |
| `results.jsonl` | what came out | `plant`, `health` |

Time stamps are UTC with milliseconds, `2026-12-11T10:00:00.000Z` (`date -u +%FT%T.%3NZ`).
`.jsonl` is one compact JSON object per line, appended with a single write, so
several processes can share a directory. A reader refuses unknown fields; adding or
changing a field needs a new `schema` number.

## manifest.json

| key | type | note |
|---|---|---|
| `schema` | 1 | |
| `host` | `cores`, `mem_total_bytes` (optional), `os`, `arch`, `go_version` | no host name or address; `go_version` is the Go that built `crbx-fz` |
| `engine` | `version`, `commit` | `commit` is `unknown` without VCS stamping (`go run`), `-dirty` for changed files |
| `command` | list of strings | cut down, see below |
| `start`, `end` | time | no `end`: still running, or the recorder was killed |
| `exit_code` | number | 128+N when signal N ended the command, 127 when it did not start |
| `price_per_hour_eur` | number, optional | from `--price-per-hour` |
| `sampling` | `host` (bool), `interval_s`, `note` | off Linux `host` is false and `note` says why |
| `events_rejected` | number, optional | lines of `CRBX_EVENTS` that were not a valid event |

## cost.json (optional, its own version)

Next to `manifest.json`, written by `record` only when a price was given, and by `crbx-fz note-triage`. It has its
own `schema` (1) so the manifest stays as it is; see `docs/cost-ledger.md`.

## host.jsonl

`ts`, and each of these when the host said it: `cpu_busy` (0..1 since the previous
sample, so not in the first one), `load1`, `load5`, `load15`, `mem_available_bytes`,
`swap_used_bytes`, `psi_cpu_some_avg10`, `psi_mem_some_avg10`, `psi_io_some_avg10`
(percent, `/proc/pressure`), `disk_busy` (0..1, the busiest physical disk),
`cpu_temp_c` (highest sensor of `coretemp`, `k10temp`, `zenpower` or `cpu_thermal`).
One sample at the start, one per interval, one at the end.

## Host sources

The one table of what is read from the host. `engine/telemetry/host_linux.go` (the sampler) and
`ops/pve01/gate-v2.sh` (the pve01 launch gate) read these and nothing else for the quantities they
share; both are tested against the directory `engine/telemetry/testdata/host/basic` (a fake root with
`proc/`, `sys/`, and for the gate `gate/`) whose expected numbers are in its `expect.env`
(`engine/telemetry/host_fixture_test.go`, `ops/pve01/test-gate-v2.sh`). Change a source here, in both
readers and in the fixture, or the tests fail.

| quantity | source | rule | unit | sampler | gate |
|---|---|---|---|---|---|
| load | `/proc/loadavg` | first three fields | load | `load1/5/15` | printed; `load5>=6` denies (integer part of field 2 is 6 or more) |
| memory available | `/proc/meminfo` `MemAvailable:` (kB) | the line must end in `kB` | kiB, bytes in the sampler | `mem_available_bytes` | rounded down to GiB (as `free -g`); under 12 denies |
| CPU temperature | `/sys/class/hwmon/hwmon*/name` is `coretemp`, `k10temp`, `zenpower` or `cpu_thermal`; its `temp*_input` | highest value; an unreadable input is skipped | millidegrees, degrees in the sampler | `cpu_temp_c` | per reading: highest of these and of `hwmon2/temp1_input` (the file gate v1 read); average of 3 readings 8 s apart 86 or more, or highest reading 90 or more, denies; no reading at all denies |
| CPU pressure | `/proc/pressure/cpu`, the `some` line | the sampler takes `avg10=`, the gate prints `avg60=` | percent | `psi_cpu_some_avg10` | printed only, never decides |
| shm free | `df -P -k /dev/shm` (fixture: `gate/shm_avail_kib`) | rounded down to GiB; under 4 denies | kiB | not sampled | gate only |
| claude sessions | `/proc/[0-9]*/cmdline`, NULs as spaces, starts with `claude -p You are an unattended` | count; 3 or more denies | count | not sampled | gate only |

The gate takes the temperature the same way as the sampler (by sensor name) and keeps the old fixed
file as a floor, so on this host the gate can only read as hot or hotter than gate v1 did. The two
PSI windows differ on purpose (the gate line has always shown `avg60`); the gate does not decide on it.

## events.jsonl

`ts`, `phase`, `event` (`start`, `end`, `note`), `id`, and optional `fields` (an
object of strings). A start and an end belong together when `phase` and `id` match.

## results.jsonl

`kind`, `id`, `outcome`, `wall_s` (two decimals), and optional `execs`,
`execs_per_sec`, `new_interesting`.

| kind | id | outcome |
|---|---|---|
| `plant-control` | `GEN/LIB` | `control-ok`, `control-FAIL:<outcome>` |
| `plant-defect` | defect id | `killed-by-seeds`, `killed-by-fuzz`, `survived`, `harness-error` |
| `health-control` | target id | `ok`, `failed`, `not-built`, `inconclusive` |
| `health-mutant` | `TARGET#N` (the N-th changed copy) | `killed`, `survived`, `not-built`, `inconclusive` |

`outcome` of a `plant-defect` is as measured: when the control failed the defect
results do not count.

## Limits of the text

| value | characters | at most |
|---|---|---|
| `phase`, `kind`, `outcome`, field name | `A-Za-z0-9 _ . : -` | 64 |
| `id` | the same and `/ @ # , + * ( ) [ ]` | 200 |
| field value | `A-Za-z0-9 _ . : / @ # , + % -`, or exactly `<dropped>` | 64, 8 fields |

A field whose name contains `token`, `secret`, `passw`, `passphrase`, `credential`,
`apikey`/`api_key`, `privatekey`/`private_key`, `auth` or `cookie` (any case) is
written with the value `<dropped>`. An event or result outside these limits is not
written.

## What is never recorded

Input bytes, crash data, output of the command, the environment. Of the command
line: the base name of the command, `--`, long flag names, one-letter flags, the
`go test` flags, and values that look like a path (start with `/`, `./`, `../` or
`~/`, no `=`, `:`, `+` or space, nothing secret-like in them). The rest is
`<dropped>`, and so is whatever follows a flag with a secret-like name.

What this does not catch: a secret that looks like a path is kept; a `--word` that
is itself a secret is kept as a flag name; and a program that holds the
`CRBX_EVENTS` path (the harness code under `plant` inherits it) can put up to 64
allowed characters into a field, so these rules prevent accidents, not a program
that sets out to leak.

## CRBX_EVENTS

`crbx-fz record` exports `CRBX_EVENTS`, a file the command may append lines to:

```sh
echo "CRBX-EVENT build start engine jobs=2" >> "$CRBX_EVENTS"
```

`CRBX-EVENT <phase> <start|end|note> <id> [k=v ...]`. The recorder reads the file
twice a second and stamps an event when it reads it, so `ts` can be up to about
half a second late and very short phases read as zero. The file is outside the
telemetry directory and is removed at the end; lines that do not parse are only
counted.

## Shared test vector

`engine/telemetry/testdata/vector.tsv` is a fixed list of events and results;
`testdata/golden/{events,results}.jsonl` is what a writer of schema 1 must produce
from it, byte for byte. Keys are in the order above, field names sorted, no spaces,
`<` and `>` not escaped, whole numbers without a decimal point. Columns (tab
separated): `event ts phase event id [k=v ...]` and
`result kind id outcome wall_s execs execs_per_sec new_interesting` (`-` = absent).
The Go writer is tested against it; the keyorix bash writer will be checked against
the same golden files later.
