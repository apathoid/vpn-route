# Entrypoint permitted by sudoers (immutable Nix store path).
# Network operations are always scoped to the authenticated vopono namespace.
# jq programs below use jq variables ($prefix, $t, $ip, $port), not Bash variables.
# SC2016 is excluded via excludeShellChecks in vpn-route.nix, not here.
set -euo pipefail

host_ip()  { "$VPN_ROUTE_NSENTER" --net=/proc/1/ns/net -- "$VPN_ROUTE_IP" "$@"; }
host_nft() { "$VPN_ROUTE_NSENTER" --net=/proc/1/ns/net -- "$VPN_ROUTE_NFT" "$@"; }

# Consume native logs privately. The only retained information is a root-only
# marker for the untagged Box.Start completion event. Drain the pipe after it.
scan_proxy_start() {
  local marker="$1" line
  local event='^[+-][0-9]{4} [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} INFO sing-box started \([0-9]+(\.[0-9]+)?s\)$'
  while IFS= read -r line; do
    if [[ "$line" =~ $event ]]; then
      : > "$marker"
      cat >/dev/null
      return
    fi
  done
}

wait_proxy_tun() {
  local pid="$1" marker="$2" attempt
  for ((attempt=0; attempt<100; attempt++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo 'vpn-route: sing-box exited before TUN initialization' >&2
      return 1
    fi
    if [[ -f "$marker" ]] && "$VPN_ROUTE_IP" link show dev tun0 >/dev/null 2>&1 &&
       kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo 'vpn-route: sing-box TUN initialization timed out' >&2
  return 1
}

if [[ "$(id -u)" != 0 || -z "${SUDO_UID:-}" || "$SUDO_UID" == 0 ]]; then
  echo 'vpn-route: expected sudo from an authorized non-root user' >&2
  exit 2
fi
# sudo supplies SUDO_GID at runtime; guard it explicitly so both ShellCheck
# and the privilege-drop path reject a missing or malformed invoking GID.
sudo_gid="${SUDO_GID:-}"
if [[ ! "$sudo_gid" =~ ^[0-9]+$ || -z "${SUDO_USER:-}" ]]; then
  echo 'vpn-route: expected a valid invoking GID and user from sudo' >&2
  exit 2
fi


# Enter a previously prepared vopono namespace without intercepting the
# original stdin/stdout/stderr. This is the only elevated process on the
# application's execution path; privileges and capabilities are dropped
# *before* the environment snapshot or user command is opened/executed.
if [[ "${1:-}" == '--enter' ]]; then
  if (( $# < 5 )) || [[ "${4:-}" != '--' ]]; then
    echo 'Usage: privileged --enter NAMESPACE ENV_FILE -- COMMAND [ARG...]' >&2
    exit 2
  fi
  target_ns="$2"; env_file="$3"; shift 4
  if [[ ! "$target_ns" =~ ^vo_vr[0-9a-f]{6}-u([0-9]+)$ || "${BASH_REMATCH[1]:-}" != "$SUDO_UID" ]]; then
    echo 'vpn-route: refusing namespace not owned by invoking user' >&2
    exit 2
  fi
  if [[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]]; then
    echo 'vpn-route: namespace entry must start on host' >&2
    exit 2
  fi
  if [[ ! -f "$env_file" || -L "$env_file" || "$(stat -c %u "$env_file")" != "$SUDO_UID" ||
        "$(stat -c %a "$env_file")" != 600 ]]; then
    echo 'vpn-route: invalid user environment file' >&2
    exit 2
  fi
  env_dir="$(dirname -- "$env_file")"
  if [[ ! -d "$env_dir" || -L "$env_dir" || "$(stat -c %u "$env_dir")" != "$SUDO_UID" ||
        "$(stat -c %a "$env_dir")" != 700 ]]; then
    echo 'vpn-route: invalid user environment directory' >&2
    exit 2
  fi
  if ! "$VPN_ROUTE_IP" netns list | awk '{print $1}' | grep -Fxq -- "$target_ns"; then
    echo 'vpn-route: namespace not found' >&2
    exit 2
  fi
  if ! "$VPN_ROUTE_IP" netns exec "$target_ns" "$VPN_ROUTE_NFT" list chain inet vpn_route_guard output >/dev/null; then
    echo 'vpn-route: refusing entry: namespace kill switch is missing' >&2
    exit 2
  fi
  user_groups="$(id -G "$SUDO_USER" | tr ' ' ',')"
  [[ "$user_groups" =~ ^[0-9]+(,[0-9]+)*$ ]] || { echo 'vpn-route: invalid supplementary groups' >&2; exit 2; }
  # `ip netns exec` also installs /etc/netns/NAMESPACE/resolv.conf via a
  # private mount namespace, preserving WireGuard's corporate DNS settings.
  # No user-provided command is run while privileged.
  exec "$VPN_ROUTE_IP" netns exec "$target_ns" \
    "$VPN_ROUTE_SETPRIV" --reuid "$SUDO_UID" --regid "$sudo_gid" \
    --groups "$user_groups" --bounding-set=-all --inh-caps=-all \
    --ambient-caps=-all --no-new-privs \
    "$VPN_ROUTE_PYTHON" "$VPN_ROUTE_ENVEXEC" "$env_file" "$@"
fi

# Remove rules left by crashed sessions, but only for the invoking UID and
# only if their namespace no longer exists. Never flush the ruleset.
cleanup_by_tag() {
  local tag="$1" handles handle
  handles="$(host_nft -j -a list chain inet filter forward 2>/dev/null |
    "$VPN_ROUTE_JQ" -r --arg prefix "$tag:" '
      .nftables[].rule?
      | select(.comment != null and (.comment | startswith($prefix)))
      | .handle
    ' 2>/dev/null)" || return 0
  while IFS= read -r handle; do
    if [[ "$handle" =~ ^[0-9]+$ ]]; then
      host_nft delete rule inet filter forward handle "$handle" 2>/dev/null || true
    fi
  done <<< "$handles"
}

gc_stale() {
  local netns current
  current="$(host_ip netns list | awk '{print $1}')"
  while IFS= read -r netns; do
    [[ -n "$netns" ]] || continue
    [[ "$netns" =~ ^vo_vr[0-9a-f]{6}-u([0-9]+)$ ]] || continue
    [[ "${BASH_REMATCH[1]}" == "$SUDO_UID" ]] || continue
    if ! grep -Fxq -- "$netns" <<< "$current"; then
      cleanup_by_tag "vpn-route:$netns"
    fi
  done < <(host_nft -j -a list chain inet filter forward 2>/dev/null |
    "$VPN_ROUTE_JQ" -r '.nftables[].rule?.comment? // empty | capture("^vpn-route:(?<ns>vo_vr[0-9a-f]{6}-u[0-9]+):").ns' 2>/dev/null | sort -u)
}

if [[ "${1:-}" == '--gc' && $# -eq 1 ]]; then
  if [[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]]; then
    echo 'vpn-route: gc must run in host namespace' >&2; exit 2
  fi
  gc_stale
  echo 'vpn-route: stale session rules reconciled' >&2
  exit 0
fi
# Composite policies are configured by a separate, strictly validated backend.
# It shares the existing vopono namespace guardian, NOPASSWD boundary and
# tag-based host-firewall GC. No user-controlled shell hooks are executed.
if [[ "${1:-}" == composite ]]; then
  gc_stale
  exec "$VPN_ROUTE_PYTHON" "$VPN_ROUTE_COMPOSITE_HELPER" "$@"
fi
if (( $# != 5 )); then
  echo 'Usage: privileged wireguard|amneziawg|proxy CONFIG IPv4 PORT tcp|udp|both' >&2
  exit 2
fi
kind="$1"; config="$2"; server_ip="$3"; server_port="$4"; network="$5"
[[ "$kind" == wireguard || "$kind" == amneziawg || "$kind" == proxy ]] || exit 2
[[ "$network" == tcp || "$network" == udp || "$network" == both ]] || exit 2
[[ "$kind" == proxy || "$network" == udp ]] || exit 2
if [[ "$(readlink /proc/self/ns/net)" == "$(readlink /proc/1/ns/net)" ]]; then
  echo 'vpn-route: refusing to configure the host namespace as a tunnel' >&2
  exit 2
fi
ns_name="$("$VPN_ROUTE_IP" netns identify "$$" | head -n 1)"
if [[ ! "$ns_name" =~ ^vo_vr[0-9a-f]{6}-u([0-9]+)$ || "${BASH_REMATCH[1]:-}" != "$SUDO_UID" ]]; then
  echo "vpn-route: unexpected namespace: $ns_name" >&2
  exit 2
fi

# Reject malformed literals before passing them to nftables expressions.
if [[ ! "$server_ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then exit 2; fi
IFS=. read -r a b c d <<< "$server_ip"
for octet in "$a" "$b" "$c" "$d"; do
  [[ "$octet" =~ ^[0-9]+$ ]] && (( 10#$octet <= 255 )) || exit 2
done
[[ "$server_port" =~ ^[0-9]{1,5}$ ]] && (( server_port >= 1 && server_port <= 65535 )) || exit 2

# Check private runtime config, never accept an arbitrary root-owned input.
if [[ ! -f "$config" || -L "$config" || "$(stat -c %u "$config")" != "$SUDO_UID" ||
      "$(stat -c %a "$config")" != 600 ]]; then
  echo 'vpn-route: invalid config owner/mode/symlink' >&2
  exit 2
fi
workdir="$(dirname "$config")"
if [[ ! -d "$workdir" || -L "$workdir" || "$(stat -c %u "$workdir")" != "$SUDO_UID" ||
      "$(stat -c %a "$workdir")" != 700 ]]; then
  echo 'vpn-route: invalid runtime directory ownership' >&2
  exit 2
fi

wan_iface="$("$VPN_ROUTE_IP" -o -4 route show default | awk '{for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1);exit}}')"
[[ "$wan_iface" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { echo 'No namespace WAN veth' >&2; exit 1; }
peer_ifindex="$("$VPN_ROUTE_IP" -o link show dev "$wan_iface" | sed -nE 's/^[0-9]+: [^@[:space:]]+@if([0-9]+):.*/\1/p')"
[[ "$peer_ifindex" =~ ^[1-9][0-9]*$ ]] || { echo 'No host veth peer ifindex' >&2; exit 1; }
host_iface="$(host_ip -o link show | awk -v idx="$peer_ifindex" '$1 == idx ":" {n=$2;sub(/@.*/, "", n);print n;exit}')"
[[ "$host_iface" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { echo 'No host-side veth interface' >&2; exit 1; }
link_detail="$(host_ip -d -o link show dev "$host_iface")"
[[ "$link_detail" == *"link-netns $ns_name"* ]] || { echo 'Host veth is attached to a different namespace' >&2; exit 1; }
host_nft -j list chain inet filter forward >/dev/null || { echo 'Host inet filter forward missing' >&2; exit 1; }

root_proxy_dir=''
wg_iface=''
awg_iface=''
awg_mtu=''
awg_addresses=()
if [[ "$kind" == amneziawg ]]; then
  # A namespace-unique device name also prevents collisions in the userspace
  # UAPI socket directory, which is shared between mount namespaces.
  awg_iface="awg${ns_name:5:6}"
  meta="$workdir/amneziawg-meta.json"
  if [[ ! -f "$meta" || -L "$meta" || "$(stat -c %u "$meta")" != "$SUDO_UID" ||
        "$(stat -c %a "$meta")" != 600 ]]; then
    echo 'vpn-route: invalid AmneziaWG metadata file' >&2
    exit 2
  fi
  # Restrict netlink inputs to validated, private/runtime config values.
  "$VPN_ROUTE_JQ" -e '
    (keys | sort) == ["addresses", "mtu"]
    and (.mtu | type == "number" and . == floor and . >= 576 and . <= 1500)
    and (.addresses | type == "array" and length >= 1 and length <= 8)
    and all(.addresses[]; type == "string" and test("^[0-9]{1,3}(\\.[0-9]{1,3}){3}/(3[0-2]|[12]?[0-9])$"))
  ' "$meta" >/dev/null || { echo 'Invalid AWG metadata' >&2; exit 2; }
  awg_mtu="$("$VPN_ROUTE_JQ" -er '.mtu' "$meta")"
  mapfile -t awg_addresses < <("$VPN_ROUTE_JQ" -r '.addresses[]' "$meta")
  # Reject arbitrary config hooks before elevated tool invocation (CLI removes
  # them; this is defense in depth, not a substitute for file permissions).
  [[ "$(basename -- "$config")" == amneziawg.conf ]] || exit 2
  if grep -Eiq '^[[:space:]]*(PostUp|PreUp|PostDown|PreDown|SaveConfig|Table|Address|DNS|MTU)[[:space:]]*=' "$config"; then
    echo 'Non-awg directives in generated configuration' >&2; exit 2
  fi
  # Compare the endpoint as a literal host:port, not a regex. Besides
  # avoiding ShellCheck SC1087 ($port followed by [...]), this rejects
  # ambiguous/multiple Endpoint lines and does not wildcard IPv4 dots.
  if ! awk -v expected="${server_ip}:${server_port}" '
    /^[[:space:]]*Endpoint[[:space:]]*=/ {
      value = $0
      sub(/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*/, "", value)
      sub(/[[:space:]]*$/, "", value)
      seen++
      if (value != expected) invalid = 1
    }
    END { exit !(seen == 1 && !invalid) }
  ' "$config"; then
    echo 'AmneziaWG endpoint not pinned to firewall IP' >&2
    exit 2
  fi
elif [[ "$kind" == wireguard ]]; then
  # Verify the pin against the *actual* running WireGuard peer, not merely CLI args.
  wg_iface="$("$VPN_ROUTE_WG" show interfaces | awk '{print $1}')"
  [[ "$wg_iface" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { echo 'WireGuard interface not found' >&2; exit 1; }
  count=0
  while read -r peer endpoint; do
    [[ -n "${peer:-}" ]] || continue
    ((count+=1))
    if [[ "$endpoint" != "$server_ip:$server_port" ]]; then
      echo "WireGuard endpoint mismatch: $endpoint vs $server_ip:$server_port" >&2
      exit 1
    fi
  done < <("$VPN_ROUTE_WG" show "$wg_iface" endpoints)
  (( count == 1 )) || { echo 'Expected exactly one WireGuard peer' >&2; exit 1; }
else
  # Copy and validate once in a root-only directory. The same canonical bytes
  # are checked and consumed by sing-box, never the caller-owned path.
  root_proxy_dir="$(mktemp -d /run/vpn-route-proxy.XXXXXXXX)"
  trap 'rm -f -- "$root_proxy_dir/config.json"; rmdir -- "$root_proxy_dir"' EXIT
  "$VPN_ROUTE_PYTHON" -I "$VPN_ROUTE_PROXY_CONTRACT" "$config" "$root_proxy_dir/config.json" "$server_ip" "$server_port" "$network"
  config="$root_proxy_dir/config.json"
  trap 'exit 130' INT
  trap 'exit 143' TERM
  "$VPN_ROUTE_SINGBOX" check -c "$config" >/dev/null 2>&1 || { echo 'vpn-route: privileged sing-box schema check failed' >&2; exit 2; }
fi

# All guarded resource modifications below are cleaned on normal exit or signal.
rule_tag="vpn-route:$ns_name"
sing_pid=''
awg_pid=''
guard_installed=false
stop_child() {
  local pid="$1" attempt
  # Only signal a job still owned by this shell, not a recycled PID.
  if jobs -p | grep -Fxq -- "$pid"; then
    kill -TERM "$pid" 2>/dev/null || true
    for ((attempt=0; attempt<30; attempt++)); do
      if ! jobs -p | grep -Fxq -- "$pid"; then break; fi
      sleep 0.1
    done
    if jobs -p | grep -Fxq -- "$pid"; then
      kill -KILL "$pid" 2>/dev/null || true
    fi
  fi
  wait "$pid" 2>/dev/null || true
}
cleanup() {
  trap - EXIT
  # Leave the guard in the namespace even if applications still hold it.
  # Close all egress before stopping any backend or removing host exceptions.
  if [[ "$guard_installed" == true ]]; then
    if ! "$VPN_ROUTE_NFT" insert rule inet vpn_route_guard output counter drop &&
       ! "$VPN_ROUTE_IP" link set dev "$wan_iface" down; then
      echo 'vpn-route: unable to close namespace egress during teardown' >&2
    fi
  fi
  if [[ -n "$sing_pid" ]]; then
    stop_child "$sing_pid"
  fi
  if [[ -n "$awg_pid" ]]; then
    stop_child "$awg_pid"
    "$VPN_ROUTE_IP" link del dev "$awg_iface" 2>/dev/null || true
  fi
  cleanup_by_tag "$rule_tag"
  if [[ -n "$root_proxy_dir" ]]; then
    rm -f -- "$root_proxy_dir/config.json" "$root_proxy_dir/backend-started"
    rmdir -- "$root_proxy_dir"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Namespace egress deny happens *before* any host forwarding is opened.
# Existing vopono nftables base chains are left intact (another DROP still wins).
if [[ "$kind" == wireguard || "$kind" == amneziawg ]]; then
  vpn_iface="$wg_iface"
  [[ "$kind" == amneziawg ]] && vpn_iface="$awg_iface"
  "$VPN_ROUTE_NFT" -f - <<EOF
 table inet vpn_route_guard {
   chain output {
     type filter hook output priority 50; policy drop;
     oifname "lo" accept
     oifname "$vpn_iface" accept
     oifname "$wan_iface" ip daddr $server_ip udp dport $server_port accept
   }
 }
EOF
  guard_installed=true
else
  "$VPN_ROUTE_NFT" -f - <<EOF
 table inet vpn_route_guard {
   chain output {
     type filter hook output priority 50; policy drop;
     oifname "lo" accept
     ip daddr 127.0.0.1 ct status dnat counter accept
     oifname "tun0" accept
   }
 }
EOF
  guard_installed=true
  if [[ "$network" == tcp || "$network" == both ]]; then
    "$VPN_ROUTE_NFT" add rule inet vpn_route_guard output oifname "$wan_iface" ip daddr "$server_ip" tcp dport "$server_port" accept
  fi
  if [[ "$network" == udp || "$network" == both ]]; then
    "$VPN_ROUTE_NFT" add rule inet vpn_route_guard output oifname "$wan_iface" ip daddr "$server_ip" udp dport "$server_port" accept
  fi
fi

gc_stale
# These rules are inserted into the ACTUAL host drop chain. Different chains'
# ACCEPT cannot override that DROP; do not create a separate ACCEPT chain.
for proto in tcp udp; do
  if [[ "$network" != "$proto" && "$network" != both ]]; then continue; fi
  host_nft insert rule inet filter forward \
    iifname "$host_iface" ip daddr "$server_ip" "$proto" dport "$server_port" \
    counter accept comment "\"${rule_tag}:${proto}:out\""
  host_nft insert rule inet filter forward \
    oifname "$host_iface" ip saddr "$server_ip" "$proto" sport "$server_port" \
    ct state established,related counter accept comment "\"${rule_tag}:${proto}:back\""
done
printf 'vpn-route: FORWARD %s <-> %s:%s (%s)\n' "$host_iface" "$server_ip" "$server_port" "$network" >&2

if [[ "$kind" == amneziawg ]]; then
  wan_gateway="$("$VPN_ROUTE_IP" -4 route show default | awk '{for(i=1;i<=NF;i++) if ($i=="via") {print $(i+1);exit}}')"
  [[ "$wan_gateway" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || {
    echo 'AmneziaWG requires a default route via the vopono veth gateway' >&2; exit 1;
  }
  # Foreground userspace AWG: tracked/terminated by this helper. Do not use
  # awg-quick, which runs its own hooks, routes, resolver and firewall rules.
  "$VPN_ROUTE_AMNEZIAWG_GO" --foreground "$awg_iface" &
  awg_pid=$!
  device_ready=false
  for ((i=0; i<60; i++)); do
    if ! kill -0 "$awg_pid" 2>/dev/null; then break; fi
    if "$VPN_ROUTE_IP" link show dev "$awg_iface" >/dev/null 2>&1 &&
       "$VPN_ROUTE_AWG" show "$awg_iface" endpoints >/dev/null 2>&1; then
      device_ready=true
      break
    fi
    sleep 0.1
  done
  [[ "$device_ready" == true ]] || { echo 'amneziawg-go did not create a usable AWG interface' >&2; exit 1; }
  "$VPN_ROUTE_AWG" setconf "$awg_iface" "$config"
  endpoint="$("$VPN_ROUTE_AWG" show "$awg_iface" endpoints | awk 'NF >= 2 {print $2}')"
  [[ "$endpoint" == "$server_ip:$server_port" ]] || {
    echo "AmneziaWG endpoint mismatch: $endpoint vs $server_ip:$server_port" >&2; exit 1;
  }
  for addr in "${awg_addresses[@]}"; do
    "$VPN_ROUTE_IP" -4 address add "$addr" dev "$awg_iface"
  done
  "$VPN_ROUTE_IP" link set dev "$awg_iface" mtu "$awg_mtu" up
  # Keep the real UDP endpoint outside the tunnel, then route IPv4 through AWG.
  # Firewall is already policy DROP and permits only this pinned WAN endpoint.
  "$VPN_ROUTE_IP" -4 route replace "$server_ip/32" via "$wan_gateway" dev "$wan_iface"
  "$VPN_ROUTE_IP" -4 route replace default dev "$awg_iface"
elif [[ "$kind" == proxy ]]; then
  "$VPN_ROUTE_SINGBOX" --disable-color run -c "$config" </dev/null > >(scan_proxy_start "$root_proxy_dir/backend-started") 2>&1 &
  sing_pid=$!
  wait_proxy_tun "$sing_pid" "$root_proxy_dir/backend-started"
fi
# All caller-owned readiness paths are touched after privilege drop.
# This includes the existing WG/AWG branches, not just proxy.
(umask 077; "$VPN_ROUTE_SETPRIV" --reuid "$SUDO_UID" --regid "$sudo_gid" \
  --clear-groups --bounding-set=-all --inh-caps=-all --ambient-caps=-all \
  --no-new-privs touch -- "$workdir/helper-ready")

# stdin is a FIFO with one writer held by the unprivileged supervisor. EOF
# marks its death/completion; never run the user application as root.
while true; do
  if [[ -n "$sing_pid" ]] && ! kill -0 "$sing_pid" 2>/dev/null; then
    echo 'vpn-route: sing-box exited unexpectedly' >&2
    exit 1
  fi
  if [[ -n "$awg_pid" ]] && ! kill -0 "$awg_pid" 2>/dev/null; then
    echo 'vpn-route: amneziawg-go exited unexpectedly' >&2
    exit 1
  fi
  if IFS= read -r -t 0.5 _; then
    break
  else
    status=$?
    [[ "$status" -ne 1 ]] || break # EOF, not read timeout (142)
  fi
done

  while IFS= read -r line; do
    if [[ "$line" =~ $event ]]; then
      : > "$marker"
      cat >/dev/null
      return
    fi
  done
}

wait_proxy_tun() {
  local pid="$1" marker="$2" attempt
  for ((attempt=0; attempt<100; attempt++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo 'vpn-route: sing-box exited before TUN initialization' >&2
      return 1
    fi
    if "$VPN_ROUTE_IP" link show dev tun0 >/dev/null 2>&1 &&
       kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo 'vpn-route: sing-box TUN initialization timed out' >&2
  return 1
}

if [[ "$(id -u)" != 0 || -z "${SUDO_UID:-}" || "$SUDO_UID" == 0 ]]; then
  echo 'vpn-route: expected sudo from an authorized non-root user' >&2
  exit 2
fi
# sudo supplies SUDO_GID at runtime; guard it explicitly so both ShellCheck
# and the privilege-drop path reject a missing or malformed invoking GID.
sudo_gid="${SUDO_GID:-}"
if [[ ! "$sudo_gid" =~ ^[0-9]+$ || -z "${SUDO_USER:-}" ]]; then
  echo 'vpn-route: expected a valid invoking GID and user from sudo' >&2
  exit 2
fi


# Enter a previously prepared vopono namespace without intercepting the
# original stdin/stdout/stderr. This is the only elevated process on the
# application's execution path; privileges and capabilities are dropped
# *before* the environment snapshot or user command is opened/executed.
if [[ "${1:-}" == '--enter' ]]; then
  if (( $# < 5 )) || [[ "${4:-}" != '--' ]]; then
    echo 'Usage: privileged --enter NAMESPACE ENV_FILE -- COMMAND [ARG...]' >&2
    exit 2
  fi
  target_ns="$2"; env_file="$3"; shift 4
  if [[ ! "$target_ns" =~ ^vo_vr[0-9a-f]{6}-u([0-9]+)$ || "${BASH_REMATCH[1]:-}" != "$SUDO_UID" ]]; then
    echo 'vpn-route: refusing namespace not owned by invoking user' >&2
    exit 2
  fi
  if [[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]]; then
    echo 'vpn-route: namespace entry must start on host' >&2
    exit 2
  fi
  if [[ ! -f "$env_file" || -L "$env_file" || "$(stat -c %u "$env_file")" != "$SUDO_UID" ||
        "$(stat -c %a "$env_file")" != 600 ]]; then
    echo 'vpn-route: invalid user environment file' >&2
    exit 2
  fi
  env_dir="$(dirname -- "$env_file")"
  if [[ ! -d "$env_dir" || -L "$env_dir" || "$(stat -c %u "$env_dir")" != "$SUDO_UID" ||
        "$(stat -c %a "$env_dir")" != 700 ]]; then
    echo 'vpn-route: invalid user environment directory' >&2
    exit 2
  fi
  if ! "$VPN_ROUTE_IP" netns list | awk '{print $1}' | grep -Fxq -- "$target_ns"; then
    echo 'vpn-route: namespace not found' >&2
    exit 2
  fi
  if ! "$VPN_ROUTE_IP" netns exec "$target_ns" "$VPN_ROUTE_NFT" list chain inet vpn_route_guard output >/dev/null; then
    echo 'vpn-route: refusing entry: namespace kill switch is missing' >&2
    exit 2
  fi
  user_groups="$(id -G "$SUDO_USER" | tr ' ' ',')"
  [[ "$user_groups" =~ ^[0-9]+(,[0-9]+)*$ ]] || { echo 'vpn-route: invalid supplementary groups' >&2; exit 2; }
  # `ip netns exec` also installs /etc/netns/NAMESPACE/resolv.conf via a
  # private mount namespace, preserving WireGuard's corporate DNS settings.
  # No user-provided command is run while privileged.
  exec "$VPN_ROUTE_IP" netns exec "$target_ns" \
    "$VPN_ROUTE_SETPRIV" --reuid "$SUDO_UID" --regid "$sudo_gid" \
    --groups "$user_groups" --bounding-set=-all --inh-caps=-all \
    --ambient-caps=-all --no-new-privs \
    "$VPN_ROUTE_PYTHON" "$VPN_ROUTE_ENVEXEC" "$env_file" "$@"
fi

# Remove rules left by crashed sessions, but only for the invoking UID and
# only if their namespace no longer exists. Never flush the ruleset.
cleanup_by_tag() {
  local tag="$1" handles handle
  handles="$(host_nft -j -a list chain inet filter forward 2>/dev/null |
    "$VPN_ROUTE_JQ" -r --arg prefix "$tag:" '
      .nftables[].rule?
      | select(.comment != null and (.comment | startswith($prefix)))
      | .handle
    ' 2>/dev/null)" || return 0
  while IFS= read -r handle; do
    if [[ "$handle" =~ ^[0-9]+$ ]]; then
      host_nft delete rule inet filter forward handle "$handle" 2>/dev/null || true
    fi
  done <<< "$handles"
}

gc_stale() {
  local netns current
  current="$(host_ip netns list | awk '{print $1}')"
  while IFS= read -r netns; do
    [[ -n "$netns" ]] || continue
    [[ "$netns" =~ ^vo_vr[0-9a-f]{6}-u([0-9]+)$ ]] || continue
    [[ "${BASH_REMATCH[1]}" == "$SUDO_UID" ]] || continue
    if ! grep -Fxq -- "$netns" <<< "$current"; then
      cleanup_by_tag "vpn-route:$netns"
    fi
  done < <(host_nft -j -a list chain inet filter forward 2>/dev/null |
    "$VPN_ROUTE_JQ" -r '.nftables[].rule?.comment? // empty | capture("^vpn-route:(?<ns>vo_vr[0-9a-f]{6}-u[0-9]+):").ns' 2>/dev/null | sort -u)
}

if [[ "${1:-}" == '--gc' && $# -eq 1 ]]; then
  if [[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]]; then
    echo 'vpn-route: gc must run in host namespace' >&2; exit 2
  fi
  gc_stale
  echo 'vpn-route: stale session rules reconciled' >&2
  exit 0
fi
# Composite policies are configured by a separate, strictly validated backend.
# It shares the existing vopono namespace guardian, NOPASSWD boundary and
# tag-based host-firewall GC. No user-controlled shell hooks are executed.
if [[ "${1:-}" == composite ]]; then
  gc_stale
  exec "$VPN_ROUTE_PYTHON" "$VPN_ROUTE_COMPOSITE_HELPER" "$@"
fi
if (( $# != 5 )); then
  echo 'Usage: privileged wireguard|amneziawg|proxy CONFIG IPv4 PORT tcp|udp|both' >&2
  exit 2
fi
kind="$1"; config="$2"; server_ip="$3"; server_port="$4"; network="$5"
[[ "$kind" == wireguard || "$kind" == amneziawg || "$kind" == proxy ]] || exit 2
[[ "$network" == tcp || "$network" == udp || "$network" == both ]] || exit 2
[[ "$kind" == proxy || "$network" == udp ]] || exit 2
if [[ "$(readlink /proc/self/ns/net)" == "$(readlink /proc/1/ns/net)" ]]; then
  echo 'vpn-route: refusing to configure the host namespace as a tunnel' >&2
  exit 2
fi
ns_name="$("$VPN_ROUTE_IP" netns identify "$$" | head -n 1)"
if [[ ! "$ns_name" =~ ^vo_vr[0-9a-f]{6}-u([0-9]+)$ || "${BASH_REMATCH[1]:-}" != "$SUDO_UID" ]]; then
  echo "vpn-route: unexpected namespace: $ns_name" >&2
  exit 2
fi

# Reject malformed literals before passing them to nftables expressions.
if [[ ! "$server_ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then exit 2; fi
IFS=. read -r a b c d <<< "$server_ip"
for octet in "$a" "$b" "$c" "$d"; do
  [[ "$octet" =~ ^[0-9]+$ ]] && (( 10#$octet <= 255 )) || exit 2
done
[[ "$server_port" =~ ^[0-9]{1,5}$ ]] && (( server_port >= 1 && server_port <= 65535 )) || exit 2

# Check private runtime config, never accept an arbitrary root-owned input.
if [[ ! -f "$config" || -L "$config" || "$(stat -c %u "$config")" != "$SUDO_UID" ||
      "$(stat -c %a "$config")" != 600 ]]; then
  echo 'vpn-route: invalid config owner/mode/symlink' >&2
  exit 2
fi
workdir="$(dirname "$config")"
if [[ ! -d "$workdir" || -L "$workdir" || "$(stat -c %u "$workdir")" != "$SUDO_UID" ||
      "$(stat -c %a "$workdir")" != 700 ]]; then
  echo 'vpn-route: invalid runtime directory ownership' >&2
  exit 2
fi

wan_iface="$("$VPN_ROUTE_IP" -o -4 route show default | awk '{for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1);exit}}')"
[[ "$wan_iface" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { echo 'No namespace WAN veth' >&2; exit 1; }
peer_ifindex="$("$VPN_ROUTE_IP" -o link show dev "$wan_iface" | sed -nE 's/^[0-9]+: [^@[:space:]]+@if([0-9]+):.*/\1/p')"
[[ "$peer_ifindex" =~ ^[1-9][0-9]*$ ]] || { echo 'No host veth peer ifindex' >&2; exit 1; }
host_iface="$(host_ip -o link show | awk -v idx="$peer_ifindex" '$1 == idx ":" {n=$2;sub(/@.*/, "", n);print n;exit}')"
[[ "$host_iface" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { echo 'No host-side veth interface' >&2; exit 1; }
link_detail="$(host_ip -d -o link show dev "$host_iface")"
[[ "$link_detail" == *"link-netns $ns_name"* ]] || { echo 'Host veth is attached to a different namespace' >&2; exit 1; }
host_nft -j list chain inet filter forward >/dev/null || { echo 'Host inet filter forward missing' >&2; exit 1; }

root_proxy_dir=''
wg_iface=''
awg_iface=''
awg_mtu=''
awg_addresses=()
if [[ "$kind" == amneziawg ]]; then
  # A namespace-unique device name also prevents collisions in the userspace
  # UAPI socket directory, which is shared between mount namespaces.
  awg_iface="awg${ns_name:5:6}"
  meta="$workdir/amneziawg-meta.json"
  if [[ ! -f "$meta" || -L "$meta" || "$(stat -c %u "$meta")" != "$SUDO_UID" ||
        "$(stat -c %a "$meta")" != 600 ]]; then
    echo 'vpn-route: invalid AmneziaWG metadata file' >&2
    exit 2
  fi
  # Restrict netlink inputs to validated, private/runtime config values.
  "$VPN_ROUTE_JQ" -e '
    (keys | sort) == ["addresses", "mtu"]
    and (.mtu | type == "number" and . == floor and . >= 576 and . <= 1500)
    and (.addresses | type == "array" and length >= 1 and length <= 8)
    and all(.addresses[]; type == "string" and test("^[0-9]{1,3}(\\.[0-9]{1,3}){3}/(3[0-2]|[12]?[0-9])$"))
  ' "$meta" >/dev/null || { echo 'Invalid AWG metadata' >&2; exit 2; }
  awg_mtu="$("$VPN_ROUTE_JQ" -er '.mtu' "$meta")"
  mapfile -t awg_addresses < <("$VPN_ROUTE_JQ" -r '.addresses[]' "$meta")
  # Reject arbitrary config hooks before elevated tool invocation (CLI removes
  # them; this is defense in depth, not a substitute for file permissions).
  [[ "$(basename -- "$config")" == amneziawg.conf ]] || exit 2
  if grep -Eiq '^[[:space:]]*(PostUp|PreUp|PostDown|PreDown|SaveConfig|Table|Address|DNS|MTU)[[:space:]]*=' "$config"; then
    echo 'Non-awg directives in generated configuration' >&2; exit 2
  fi
  # Compare the endpoint as a literal host:port, not a regex. Besides
  # avoiding ShellCheck SC1087 ($port followed by [...]), this rejects
  # ambiguous/multiple Endpoint lines and does not wildcard IPv4 dots.
  if ! awk -v expected="${server_ip}:${server_port}" '
    /^[[:space:]]*Endpoint[[:space:]]*=/ {
      value = $0
      sub(/^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*/, "", value)
      sub(/[[:space:]]*$/, "", value)
      seen++
      if (value != expected) invalid = 1
    }
    END { exit !(seen == 1 && !invalid) }
  ' "$config"; then
    echo 'AmneziaWG endpoint not pinned to firewall IP' >&2
    exit 2
  fi
elif [[ "$kind" == wireguard ]]; then
  # Verify the pin against the *actual* running WireGuard peer, not merely CLI args.
  wg_iface="$("$VPN_ROUTE_WG" show interfaces | awk '{print $1}')"
  [[ "$wg_iface" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { echo 'WireGuard interface not found' >&2; exit 1; }
  count=0
  while read -r peer endpoint; do
    [[ -n "${peer:-}" ]] || continue
    ((count+=1))
    if [[ "$endpoint" != "$server_ip:$server_port" ]]; then
      echo "WireGuard endpoint mismatch: $endpoint vs $server_ip:$server_port" >&2
      exit 1
    fi
  done < <("$VPN_ROUTE_WG" show "$wg_iface" endpoints)
  (( count == 1 )) || { echo 'Expected exactly one WireGuard peer' >&2; exit 1; }
else
  # Copy and validate once in a root-only directory. The same canonical bytes
  # are checked and consumed by sing-box, never the caller-owned path.
  root_proxy_dir="$(mktemp -d /run/vpn-route-proxy.XXXXXXXX)"
  trap 'rm -f -- "$root_proxy_dir/config.json"; rmdir -- "$root_proxy_dir"' EXIT
  "$VPN_ROUTE_PYTHON" -I "$VPN_ROUTE_PROXY_CONTRACT" "$config" "$root_proxy_dir/config.json" "$server_ip" "$server_port" "$network"
  config="$root_proxy_dir/config.json"
  trap 'exit 130' INT
  trap 'exit 143' TERM
  "$VPN_ROUTE_SINGBOX" check -c "$config" >/dev/null 2>&1 || { echo 'vpn-route: privileged sing-box schema check failed' >&2; exit 2; }
fi

# All guarded resource modifications below are cleaned on normal exit or signal.
rule_tag="vpn-route:$ns_name"
sing_pid=''
awg_pid=''
cleanup() {
  trap - EXIT
  if [[ -n "$sing_pid" ]]; then
    kill -TERM "$sing_pid" 2>/dev/null || true
    wait "$sing_pid" 2>/dev/null || true
  fi
  if [[ -n "$awg_pid" ]]; then
    kill -TERM "$awg_pid" 2>/dev/null || true
    wait "$awg_pid" 2>/dev/null || true
    "$VPN_ROUTE_IP" link del dev "$awg_iface" 2>/dev/null || true
  fi
  cleanup_by_tag "$rule_tag"
  if [[ -n "$root_proxy_dir" ]]; then
    rm -f -- "$root_proxy_dir/config.json"
    rmdir -- "$root_proxy_dir"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Namespace egress deny happens *before* any host forwarding is opened.
# Existing vopono nftables base chains are left intact (another DROP still wins).
if [[ "$kind" == wireguard || "$kind" == amneziawg ]]; then
  vpn_iface="$wg_iface"
  [[ "$kind" == amneziawg ]] && vpn_iface="$awg_iface"
  "$VPN_ROUTE_NFT" -f - <<EOF
 table inet vpn_route_guard {
   chain output {
     type filter hook output priority 50; policy drop;
     oifname "lo" accept
     oifname "$vpn_iface" accept
     oifname "$wan_iface" ip daddr $server_ip udp dport $server_port accept
   }
 }
EOF
else
  "$VPN_ROUTE_NFT" -f - <<EOF
 table inet vpn_route_guard {
   chain output {
     type filter hook output priority 50; policy drop;
     oifname "lo" accept
     ip daddr 127.0.0.1 ct status dnat counter accept
     oifname "tun0" accept
   }
 }
EOF
  if [[ "$network" == tcp || "$network" == both ]]; then
    "$VPN_ROUTE_NFT" add rule inet vpn_route_guard output oifname "$wan_iface" ip daddr "$server_ip" tcp dport "$server_port" accept
  fi
  if [[ "$network" == udp || "$network" == both ]]; then
    "$VPN_ROUTE_NFT" add rule inet vpn_route_guard output oifname "$wan_iface" ip daddr "$server_ip" udp dport "$server_port" accept
  fi
fi

gc_stale
# These rules are inserted into the ACTUAL host drop chain. Different chains'
# ACCEPT cannot override that DROP; do not create a separate ACCEPT chain.
for proto in tcp udp; do
  if [[ "$network" != "$proto" && "$network" != both ]]; then continue; fi
  host_nft insert rule inet filter forward \
    iifname "$host_iface" ip daddr "$server_ip" "$proto" dport "$server_port" \
    counter accept comment "\"${rule_tag}:${proto}:out\""
  host_nft insert rule inet filter forward \
    oifname "$host_iface" ip saddr "$server_ip" "$proto" sport "$server_port" \
    ct state established,related counter accept comment "\"${rule_tag}:${proto}:back\""
done
printf 'vpn-route: FORWARD %s <-> %s:%s (%s)\n' "$host_iface" "$server_ip" "$server_port" "$network" >&2

if [[ "$kind" == amneziawg ]]; then
  wan_gateway="$("$VPN_ROUTE_IP" -4 route show default | awk '{for(i=1;i<=NF;i++) if ($i=="via") {print $(i+1);exit}}')"
  [[ "$wan_gateway" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || {
    echo 'AmneziaWG requires a default route via the vopono veth gateway' >&2; exit 1;
  }
  # Foreground userspace AWG: tracked/terminated by this helper. Do not use
  # awg-quick, which runs its own hooks, routes, resolver and firewall rules.
  "$VPN_ROUTE_AMNEZIAWG_GO" --foreground "$awg_iface" &
  awg_pid=$!
  device_ready=false
  for ((i=0; i<60; i++)); do
    if ! kill -0 "$awg_pid" 2>/dev/null; then break; fi
    if "$VPN_ROUTE_IP" link show dev "$awg_iface" >/dev/null 2>&1 &&
       "$VPN_ROUTE_AWG" show "$awg_iface" endpoints >/dev/null 2>&1; then
      device_ready=true
      break
    fi
    sleep 0.1
  done
  [[ "$device_ready" == true ]] || { echo 'amneziawg-go did not create a usable AWG interface' >&2; exit 1; }
  "$VPN_ROUTE_AWG" setconf "$awg_iface" "$config"
  endpoint="$("$VPN_ROUTE_AWG" show "$awg_iface" endpoints | awk 'NF >= 2 {print $2}')"
  [[ "$endpoint" == "$server_ip:$server_port" ]] || {
    echo "AmneziaWG endpoint mismatch: $endpoint vs $server_ip:$server_port" >&2; exit 1;
  }
  for addr in "${awg_addresses[@]}"; do
    "$VPN_ROUTE_IP" -4 address add "$addr" dev "$awg_iface"
  done
  "$VPN_ROUTE_IP" link set dev "$awg_iface" mtu "$awg_mtu" up
  # Keep the real UDP endpoint outside the tunnel, then route IPv4 through AWG.
  # Firewall is already policy DROP and permits only this pinned WAN endpoint.
  "$VPN_ROUTE_IP" -4 route replace "$server_ip/32" via "$wan_gateway" dev "$wan_iface"
  "$VPN_ROUTE_IP" -4 route replace default dev "$awg_iface"
elif [[ "$kind" == proxy ]]; then
  "$VPN_ROUTE_SINGBOX" run -c "$config" >/dev/null 2>&1 &
  sing_pid=$!
  wait_proxy_tun "$sing_pid"
fi
# All caller-owned readiness paths are touched after privilege drop.
# This includes the existing WG/AWG branches, not just proxy.
(umask 077; "$VPN_ROUTE_SETPRIV" --reuid "$SUDO_UID" --regid "$sudo_gid" \
  --clear-groups --bounding-set=-all --inh-caps=-all --ambient-caps=-all \
  --no-new-privs touch -- "$workdir/helper-ready")

# stdin is a FIFO with one writer held by the unprivileged supervisor. EOF
# marks its death/completion; never run the user application as root.
while true; do
  if [[ -n "$sing_pid" ]] && ! kill -0 "$sing_pid" 2>/dev/null; then
    echo 'vpn-route: sing-box exited unexpectedly' >&2
    break
  fi
  if [[ -n "$awg_pid" ]] && ! kill -0 "$awg_pid" 2>/dev/null; then
    echo 'vpn-route: amneziawg-go exited unexpectedly' >&2
    break
  fi
  if IFS= read -r -t 0.5 _; then
    break
  else
    status=$?
    [[ "$status" -ne 1 ]] || break # EOF, not read timeout (142)
  fi
done
