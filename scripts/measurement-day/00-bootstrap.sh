#!/usr/bin/env bash
# Step 0: tools on a fresh Debian/Ubuntu server. Needs root and network (apt, go.dev). Safe to re-run.
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
# the work area lives in RAM (tmpfs) so that the disk is out of every measurement; results must be pulled before the server goes
MD_ROOT="${MD_ROOT:-/srv/md}"; mkdir -p "$MD_ROOT"
mountpoint -q "$MD_ROOT" || mount -t tmpfs -o "size=${TMPFS_SIZE:-100G},mode=0755" tmpfs "$MD_ROOT"
source "$(dirname "$0")/env.sh"
log "bootstrap: apt"
DEBIAN_FRONTEND=noninteractive apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git build-essential curl ca-certificates \
  postgresql util-linux sysstat jq time rsync python3 >/dev/null
if ! /usr/local/go/bin/go version 2>/dev/null | grep "go$GO_VERSION" >/dev/null; then
  log "bootstrap: go $GO_VERSION"
  arch=$(dpkg --print-architecture)
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${arch}.tar.gz" -o /tmp/go.tgz
  rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tgz && rm /tmp/go.tgz
fi
go version | tee -a "$MD_RES/day.log"
# unprivileged user for every measured command: no secrets, no sudo, no ssh agent
id mdrun >/dev/null 2>&1 || useradd -m -s /bin/bash mdrun
mkdir -p "$MD_ROOT"/src "$MD_ROOT"/cache "$MD_ROOT"/tmp "$MD_ROOT"/gopath "$MD_ROOT"/pgts && chown -R mdrun:mdrun "$MD_ROOT" && chown postgres:postgres "$MD_ROOT"/pgts && chmod 700 "$MD_ROOT"/pgts
# postgres for PD2 and the keyorix tests: one role and one database per lane
su postgres -c "psql -tc \"select 1 from pg_roles where rolname='mdrun'\"" | grep 1 >/dev/null \
  || su postgres -c "psql -c \"create role mdrun login superuser password 'mdrun-local-only'\""
# databases on a tablespace in tmpfs; fsync off (the differential test compares backends, it does not test durability)
su postgres -c "psql -c \"alter system set fsync=off\" -c \"alter system set synchronous_commit=off\" -c \"alter system set full_page_writes=off\" -c \"alter system set max_connections=300\"" >/dev/null
systemctl restart postgresql
su postgres -c "psql -tc \"select 1 from pg_tablespace where spcname='mdts'\"" | grep 1 >/dev/null \
  || su postgres -c "psql -c \"create tablespace mdts location '$MD_ROOT/pgts'\""
for i in 1 2 3 4 5 6 7 8; do
  su postgres -c "psql -tc \"select 1 from pg_database where datname='md_lane$i'\"" | grep 1 >/dev/null \
    || su postgres -c "createdb -O mdrun -D mdts md_lane$i"
done
log "bootstrap done (postgres on localhost only; the password is local-only: the server holds no secrets)"
