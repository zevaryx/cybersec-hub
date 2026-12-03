# shared helpers: start the server on a random high port, run headless Firefox with a fresh profile
start_server() {   # ROOT WORK
  OUT=$2/out; mkdir -p "$OUT"
  PORT=$(( 20000 + RANDOM % 40000 ))
  python3 "$HERE/server.py" "$PORT" "$1" "$OUT" & SRV=$!
  sleep 1
}
new_profile() {    # [reduced]  -> echoes a fresh profile dir; "reduced" turns on prefers-reduced-motion
  local P; P=$(mktemp -d "$WORK/prof.XXXX")
  [ "${1:-}" = reduced ] && echo 'user_pref("ui.prefersReducedMotion", 1);' > "$P/user.js"
  echo "$P"
}
ff() {             # W H PROFILE ARGS... : run headless firefox in its own process group, wait up to 60s
  local W=$1 H=$2 P=$3; shift 3
  MOZ_HEADLESS_WIDTH=$W MOZ_HEADLESS_HEIGHT=$H setsid firefox --headless --no-remote --profile "$P" --window-size=$W,$H "$@" >/dev/null 2>&1 & FP=$!
}
stop_ff() { kill -- -$FP 2>/dev/null; kill $FP 2>/dev/null; wait $FP 2>/dev/null; }
