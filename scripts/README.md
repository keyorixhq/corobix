# scripts

- `coverage-map.sh`: replay existing fuzz corpora and report per-function coverage (see the header of the script).
- `rediscovery-check.sh`: weekly regression monitor for KFZ-2026-001 (digitorus/pkcs7 BER amplification). It resolves `@latest` of pkcs7 and timestamp into a throwaway module and exits non-zero (and posts to `$NTFY_TOPIC` if set) when the amplification comes back. Deploy it as a weekly systemd timer or a cron entry on a host with network access and Go >= 1.27; it needs no checkout. It currently runs only on the dashdiag VM (7 clean weekly runs, 2026-09-21 to 2026-11-02), which is being shut down, so it has to be re-homed before then. This copy is byte-identical to the deployed one (sha256 618a8371baca96fa40d24aa0ac9e2a3ded3d2ca92183e7a2644f86e7896f7174). The ntfy topic is not stored here.

The triage pipeline (triage-intake, report-prep, upstream-verify) is operations code and lives in the private ops repo, not here: corobix-private `ops/triage/`. This repository holds data and the tools whose input is data (registry, progression).
