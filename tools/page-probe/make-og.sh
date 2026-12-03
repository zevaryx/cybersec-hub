#!/bin/bash
# Make a 1200x630 og-image in the cybersec-hub theme.
# Usage: make-og.sh SITE_ROOT OUT.png "TITLE" ["KICKER"] ["STATUS"] ["SUBTITLE"]
#   STATUS: BREAKING | DEVELOPING | UPDATED | RETIRED (pass "" to omit the chip)
set -u
HERE=$(dirname "$(realpath "$0")")
q=$(python3 -c 'import sys,urllib.parse as u;print(u.urlencode({"title":sys.argv[1],"kicker":sys.argv[2],"status":sys.argv[3],"sub":sys.argv[4]}))' "$3" "${4:-}" "${5:-}" "${6:-}")
exec "$HERE/shot.sh" "$1" "/__tool/og-card.html?$q" 1200 630 "$2"
