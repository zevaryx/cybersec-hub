#!/bin/bash
# Horizontal-overflow + JS-error probe for plain (non-deck) pages at 1920/1440/1280/1024/390/360/320 wide.
# Usage: probe-page.sh SITE_ROOT PATH [PATH...]      e.g. probe-page.sh docs / /news/ /news/breaking/pqc-break/
# Exit 0 when every page is clean at every width. Work files in ~/.cache/page-probe (cleaned up).
set -u
HERE=$(dirname "$(realpath "$0")"); . "$HERE/common.sh"
ROOT=$(realpath "$1"); shift
mkdir -p "$HOME/.cache/page-probe"; WORK=$(mktemp -d "$HOME/.cache/page-probe/run.XXXX")
start_server "$ROOT" "$WORK"
trap 'kill $SRV 2>/dev/null; command rm -rf "$WORK"' EXIT
n=0
for path in "$@"; do
  for s in 1920x1080 1440x900 1280x800 1024x768 390x844 360x800 320x640; do
    W=${s%x*}; H=${s#*x}; n=$((n+1)); tag="p${n}_$W"
    P=$(new_profile)
    ff "$W" "$H" "$P" "http://127.0.0.1:$PORT/__harness?path=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1]))' "$path")&w=$W&h=$H&tag=$tag"
    for _ in $(seq 1 120); do [ -s "$OUT/$tag.json" ] && break; sleep 0.5; done
    stop_ff; command rm -rf "$P"
    [ -s "$OUT/$tag.json" ] || echo "{\"tag\":\"$tag\",\"timeout\":true}" > "$OUT/$tag.json"
    python3 - "$OUT/$tag.json" "$path" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); path = sys.argv[2]
probs = []
if r.get('timeout'): probs.append('TIMEOUT (no report)')
if r.get('docOverX', 0) > 0: probs.append('page scrolls sideways by %dpx' % r['docOverX'])
probs += ['too wide: ' + x for x in r.get('wide', [])]
probs += ['JS error: ' + e for e in r.get('errors', [])]
print('%-34s %5s  %s' % (path, r.get('w', '?'), 'clean' if not probs else 'PROBLEMS'))
for p in probs: print('      ' + p)
open(sys.argv[1] + '.bad', 'w').write(str(len(probs)))
PY
  done
done
bad=$(cat "$OUT"/*.bad | awk "{s+=\$1} END {print s+0}")
exit $(( bad > 0 ))
