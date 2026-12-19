#!/usr/bin/env bash
# price-lookup.sh [HOST] [PRICES.tsv]: print the EUR per hour of HOST (default: MD_HOST_ID, else `hostname -s`)
# from prices.tsv next to this script. Exit 0 and a number when the host has one; exit 1 and nothing on stdout when
# the host is missing or its price is `unrecorded` (the reason goes to stderr). Reads only prices.tsv.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
host="${1:-${MD_HOST_ID:-$(hostname -s)}}"
tsv="${2:-$here/prices.tsv}"
[ -r "$tsv" ] || { echo "price-lookup: $tsv not readable" >&2; exit 1; }
row="$(awk -F'\t' -v h="$host" 'BEGIN{h=tolower(h)} /^#/||$1=="host"||NF<2{next} tolower($1)==h{print $2; exit}' "$tsv")"
if [ -z "$row" ]; then echo "price-lookup: no row for host '$host' in $tsv" >&2; exit 1; fi
if ! [[ "$row" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then echo "price-lookup: price of '$host' is '$row', not a number" >&2; exit 1; fi
echo "$row"
