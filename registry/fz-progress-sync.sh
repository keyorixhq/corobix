#!/usr/bin/env bash
# Mac side of the pve01 weekly progression job (see RUNBOOK-scheduling.md).
#   fz-progress-sync.sh pull   merge pve01's progression.last results into THIS checkout
#   fz-progress-sync.sh push   send this checkout to pve01 as the new snapshot (refuses if unpulled results exist)
# Run from a clean checkout of origin/main (a worktree is fine). pve01 never gets GitHub access:
# results come back by rsync, you review the diff and commit it through a PR.
set -euo pipefail
HOST="${FZ_HOST:-pve01}"; RDIR="${FZ_REMOTE_DIR:-/root/fz-progress}"
here="$(cd "$(dirname "$0")/.." && pwd)"; cmd="${1:-}"; force="${2:-}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
rsync -a "$HOST:$RDIR/snap/registry/findings/" "$tmp/findings/"

merge() { python3 - "$here/registry/findings" "$tmp/findings" "$1" <<'PY'
import glob, json, os, sys
local, remote, mode = sys.argv[1:4]
pending = 0
for rf in sorted(glob.glob(os.path.join(remote, "KFZ-*.json"))):
    lf = os.path.join(local, os.path.basename(rf))
    if not os.path.exists(lf): continue
    r, l = json.load(open(rf)), json.load(open(lf))
    rp, lp = r.get("progression"), l.get("progression")
    if not rp or not lp: continue
    cfg = lambda p: {k: v for k, v in p.items() if k != "last"}
    if cfg(rp) != cfg(lp):
        print("skip %s: probe config differs between pve01 and this checkout" % l["id"]); continue
    if rp.get("last") == lp.get("last"): continue
    rc, lc = (rp.get("last") or {}).get("checked_at", ""), (lp.get("last") or {}).get("checked_at", "")
    if rc <= lc: continue          # local is newer or equal: nothing to pull
    pending += 1
    print("%s: %s -> %s (%s)" % (l["id"], (lp.get("last") or {}).get("latest_result", "-"), rp["last"].get("latest_result"), rc))
    if mode == "pull":
        lp["last"] = rp["last"]
        with open(lf, "w") as f: json.dump(l, f, indent=2, ensure_ascii=False); f.write("\n")
print("%d record(s) with newer results on pve01" % pending)
sys.exit(3 if (pending and mode == "check") else 0)
PY
}

case "$cmd" in
  pull)
    merge pull
    rsync -a --include='summary-*.txt' --exclude='*' "$HOST:$RDIR/logs/" "$tmp/logs/" 2>/dev/null || true
    last="$(ls "$tmp"/logs/summary-*.txt 2>/dev/null | tail -1 || true)"
    [ -n "$last" ] && { echo "--- $(basename "$last")"; cat "$last"; }
    echo "Next: python3 registry/fz.py check && python3 registry/fz.py render, then commit via PR."
    ;;
  push)
    if [ "$force" != "--force" ] && ! merge check; then
      echo "pve01 holds results not in this checkout: run 'pull' and commit first (or push --force)."; exit 1
    fi
    rsync -a --delete --exclude .git --exclude corpus/ --exclude __pycache__ --exclude .scratch "$here/" "$HOST:$RDIR/snap/"
    # private probe files referenced as ~/proj/... (not in the repo) go to FZ_PROJ on pve01
    python3 - "$here" <<'PY' | while read -r rel; do
import glob, json, os, sys
for f in glob.glob(os.path.join(sys.argv[1], "registry/findings/KFZ-*.json")):
    p = (json.load(open(f)).get("progression") or {})
    for k in ("test_file", "script"):
        v = p.get(k, "")
        if v.startswith("~/proj/"): print(v[len("~/proj/"):])
PY
      ssh "$HOST" "mkdir -p '$RDIR/proj/$(dirname "$rel")'"
      rsync -a "$HOME/proj/$rel" "$HOST:$RDIR/proj/$rel"
    done
    echo "pushed snapshot to $HOST:$RDIR/snap"
    ;;
  *) echo "usage: $0 pull|push [--force]"; exit 2 ;;
esac
