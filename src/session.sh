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
  rm -f -- "$ready_file"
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
  exec {stop_fd}>&-
  exec < "$fifo"
  exec >> "$log" 2>&1
  exec /run/wrappers/bin/sudo -n "$VPN_ROUTE_PRIVILEGED_BIN" \
    "$kind" "$config" "$ip" "$port" "$network"
) &
helper_pid=$!
ready=false
# First wait for the local backend and guard, independent of the optional probe.
# Composite starts two backends and potentially multiple DoH listeners
# sequentially. Budget local work within the existing 105s CLI deadline,
# rather than imposing the standalone 18s cap on composite.
startup_deadline=$((SECONDS + 95))
local_deadline=$((SECONDS + 18))
[[ "$kind" == composite ]] && local_deadline=$((SECONDS + 90))
while (( SECONDS < local_deadline )); do
  if ! kill -0 "$helper_pid" 2>/dev/null; then break; fi
  if [[ -f "$runtime_dir/helper-ready" ]]; then
    ready=true
    break
  fi
  sleep 0.6
done
if [[ "$ready" == true && -n "$probe" ]]; then
  ready=false
  # The probe uses at most 50s and never exceeds the remaining startup budget.
  probe_deadline=$((SECONDS + 50))
  if (( probe_deadline > startup_deadline )); then probe_deadline=$startup_deadline; fi
  for ((attempt=0; attempt<10 && SECONDS+7<=probe_deadline; attempt++)); do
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
  if ! kill -0 "$helper_pid" 2>/dev/null; then
    echo 'vpn-route: privileged helper exited unexpectedly' >&2
    exit 1
  fi
  if IFS= read -r -t 1 _ <&"$stop_fd"; then
    break
  fi
done
