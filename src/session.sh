# Unprivileged namespace guardian executed inside vopono daemon's PTY.
# It never runs the user's application, never touches the user's TTY,
# and retains the VPN/firewall until the parent CLI closes the control FIFO.
set -euo pipefail
if (( $# != 9 )) || [[ "$9" != hold ]]; then
  echo 'Usage: session KIND CONFIG IP PORT NETWORK PROBE_URL CONTROL_FIFO OWNER_PID hold' >&2
  exit 2
fi
kind="$1"; config="$2"; ip="$3"; port="$4"; network="$5"; probe="$6"; stop_fifo="$7"; owner_pid="$8"
umask 077
runtime_dir="$(dirname -- "$config")"
log="$runtime_dir/privileged.log"
fifo="$runtime_dir/owner.fifo"
ready_file="$runtime_dir/session-ready"
[[ "$stop_fifo" == "$runtime_dir/stop.fifo" && -p "$stop_fifo" && "$owner_pid" =~ ^[1-9][0-9]*$ ]] || exit 2
# Open both ends: a missing/crashed CLI cannot leave us blocked in open().
exec {stop_fd}<> "$stop_fifo"
: > "$log"
mkfifo -m 600 "$fifo"
exec {control_fd}<> "$fifo"
helper_pid=''
# shellcheck disable=SC2329
cleanup() {
  trap - EXIT
  exec {control_fd}>&- || true
  exec {stop_fd}>&- || true
  if [[ -n "$helper_pid" ]]; then
    wait "$helper_pid" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
(
  exec {control_fd}>&-
  exec < "$fifo"
  exec >> "$log" 2>&1
  exec /run/wrappers/bin/sudo -n "$VPN_ROUTE_PRIVILEGED_BIN" \
    "$kind" "$config" "$ip" "$port" "$network"
) &
helper_pid=$!
ready=false
# First wait for the local backend and guard, independent of the optional probe.
# 18 seconds accommodates standalone's 10s TUN deadline and composite setup.
for ((attempt=0; attempt<30; attempt++)); do
  if ! kill -0 "$helper_pid" 2>/dev/null; then break; fi
  if [[ -f "$runtime_dir/helper-ready" ]]; then
    ready=true
    break
  fi
  sleep 0.6
done
if [[ "$ready" == true && -n "$probe" ]]; then
  ready=false
  # The outer CLI waits 105s. Keep local readiness + probes within that bound.
  for ((attempt=0; attempt<10; attempt++)); do
    if ! kill -0 "$helper_pid" 2>/dev/null; then break; fi
    if curl --noproxy '*' -4 --fail --silent \
         --connect-timeout 3 --max-time 7 "$probe" >/dev/null 2>/dev/null; then
      ready=true
      break
    fi
    sleep 0.6
  done
fi
if [[ "$ready" != true ]] || ! kill -0 "$helper_pid" 2>/dev/null; then
  echo 'vpn-route: tunnel validation failed; application was NOT launched.' >&2
  if [[ "$kind" != proxy && "$kind" != composite ]]; then tail -n 90 "$log" >&2; fi
  exit 1
fi
: > "$ready_file"
chmod 600 "$ready_file"
# The owner CLI sends "stop" after the foreground application exits.
# If the owner is killed before then, poll its PID and fail closed instead.
# The guardian never consumes or relays terminal keystrokes.
while kill -0 "$owner_pid" 2>/dev/null; do
  if IFS= read -r -t 1 _ <&"$stop_fd"; then
    break
  fi
done
