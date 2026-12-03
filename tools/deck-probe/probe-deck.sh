#!/bin/bash
# Overflow + JS-error probe for a cybersec-hub deck at the standard 7 sizes.
# Usage: probe-deck.sh DOCS_ROOT DECK_PATH [WORKDIR]
#   e.g. probe-deck.sh docs talks/fuzzing
# Uses a random high port, a fresh headless Firefox profile per run, stops only its own server.
set -u
ROOT=$(realpath "$1"); DECK=${2%/}; mkdir -p "$HOME/.cache/deck-probe"; WORK=${3:-$(mktemp -d "$HOME/.cache/deck-probe/run.XXXX")}; OWNWORK=${3:-yes}
HERE=$(dirname "$(realpath "$0")"); OUT=$WORK/out; mkdir -p "$OUT"
PORT=$(( 20000 + RANDOM % 40000 ))
python3 "$HERE/server.py" "$PORT" "$ROOT" "$OUT" "$DECK" & SRV=$!
trap 'kill $SRV 2>/dev/null; command rm -rf "$WORK"/prof.*; [ "$OWNWORK" = yes ] && command rm -rf "$WORK"' EXIT
sleep 1
run() { # W H VIEW TAG
  local P; P=$(mktemp -d "$WORK/prof.XXXX"); command rm -f "$OUT/$4.json"
  MOZ_HEADLESS_WIDTH=$1 MOZ_HEADLESS_HEIGHT=$2 setsid firefox --headless --no-remote --profile "$P" --window-size=$1,$2 \
    "http://127.0.0.1:$PORT/__harness?w=$1&h=$2&v=$3&tag=$4" >/dev/null 2>&1 & local FP=$!
  for _ in $(seq 1 120); do [ -s "$OUT/$4.json" ] && break; sleep 0.5; done
  kill -- -$FP 2>/dev/null; kill $FP 2>/dev/null; wait $FP 2>/dev/null
  [ -s "$OUT/$4.json" ] || echo "$4 TIMEOUT"
}
for s in 1920x1080 1440x900 1280x800 1024x768; do run ${s%x*} ${s#*x} slides "s$s"; done
for w in 390 360 320; do run $w 844 scroll "m$w"; done
python3 "$HERE/summarize.py" "$OUT"
