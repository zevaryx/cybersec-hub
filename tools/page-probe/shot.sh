#!/bin/bash
# Screenshot a page of a static site with headless Firefox.
# Usage: shot.sh SITE_ROOT PATH WIDTH HEIGHT OUT.png [reduced]
#   reduced: turn on prefers-reduced-motion.  The capture is the viewport (WIDTHxHEIGHT), taken ~4s after load.
set -u
HERE=$(dirname "$(realpath "$0")"); . "$HERE/common.sh"
ROOT=$(realpath "$1"); PATHQ=$2; W=$3; H=$4; DEST=$(realpath -m "$5"); MODE=${6:-}
mkdir -p "$HOME/.cache/page-probe"; WORK=$(mktemp -d "$HOME/.cache/page-probe/shot.XXXX")
start_server "$ROOT" "$WORK"
trap 'kill $SRV 2>/dev/null; command rm -rf "$WORK"' EXIT
command rm -f "$DEST"
P=$(new_profile "$MODE")
ff "$W" "$H" "$P" --screenshot "$DEST" "http://127.0.0.1:$PORT$PATHQ"
for _ in $(seq 1 60); do [ -s "$DEST" ] && break; sleep 0.5; done
sleep 0.5; stop_ff
[ -s "$DEST" ] && echo "saved $DEST" || { echo "screenshot failed"; exit 1; }
