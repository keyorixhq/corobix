#!/usr/bin/env bash
# Step 0: tools on a fresh Debian/Ubuntu server. Needs root and network (apt, go.dev). Safe to re-run.
source "$(dirname "$0")/env.sh"
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
log "bootstrap: apt"
DEBIAN_FRONTEND=noninteractive apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git build-essential curl ca-certificates \
  postgresql util-linux linux-cpupower sysstat jq time rsync python3 >/dev/null
if ! /usr/local/go/bin/go version 2>/dev/null | grep "go$GO_VERSION" >/dev/null; then
  log "bootstrap: go $GO_VERSION"
  arch=$(dpkg --print-architecture)
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${arch}.tar.gz" -o /tmp/go.tgz
  rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tgz && rm /tmp/go.tgz
fi
go version | tee -a "$MD_RES/day.log"
# unprivileged user for every measured command: no secrets, no sudo, no ssh agent
id mdrun >/dev/null 2>&1 || useradd -m -s /bin/bash mdrun
mkdir -p "$MD_ROOT"/src "$MD_ROOT"/cache && chown -R mdrun:mdrun "$MD_ROOT"
# postgres for PD2 and the keyorix tests: one role and one database per lane
su postgres -c "psql -tc \"select 1 from pg_roles where rolname='mdrun'\"" | grep 1 >/dev/null \
  || su postgres -c "psql -c \"create role mdrun login superuser password 'mdrun-local-only'\""
for i in 1 2 3 4; do
  su postgres -c "psql -tc \"select 1 from pg_database where datname='md_lane$i'\"" | grep 1 >/dev/null \
    || su postgres -c "createdb -O mdrun md_lane$i"
done
log "bootstrap done (postgres on localhost only; the password is local-only: the server holds no secrets)"
