#!/usr/bin/env python3
"""Root-only namespace executor for declarative WG/AWG/sing-box composite policies.

No shell, hooks, or VPN-client-supplied scripts are executed. Network changes
are scoped to the calling user's vopono namespace; host FORWARD exceptions
are paired with cleanup. The process lives until guardian closes stdin.
"""
import importlib.util
import ipaddress
import fcntl
import json
import os
import grp
import pwd
import tempfile
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import time
import threading


def die(message):
    raise RuntimeError(message)


def cmd(*args, capture=False, check=True):
    result = subprocess.run(list(map(str, args)), check=check,
                            stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.PIPE if capture else None,
                            text=True)
    return result.stdout.strip() if capture else result


def policy_contract_module():
    path = os.environ.get('VPN_ROUTE_POLICY_CONTRACT',
                          str(Path(__file__).with_name('composite_policy.py')))
    spec = importlib.util.spec_from_file_location('vpn_route_policy_contract', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def dns_contract_module():
    path = os.environ.get('VPN_ROUTE_DNS_CONTRACT',
                          str(Path(__file__).with_name('composite_dns_contract.py')))
    spec = importlib.util.spec_from_file_location('vpn_route_dns_runtime_contract', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def native_policy_module():
    path = os.environ.get('VPN_ROUTE_NATIVE_POLICY',
                          str(Path(__file__).with_name('composite_native_policy.py')))
    spec = importlib.util.spec_from_file_location('vpn_route_native_policy', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def proxy_contract_module():
    path = os.environ.get('VPN_ROUTE_PROXY_CONTRACT', str(Path(__file__).with_name('proxy_composite_contract.py')))
    spec = importlib.util.spec_from_file_location('vpn_route_proxy_runtime_contract', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_proxy_runtime_config(config, peer, iface):
    """Independent root-side validation of user-owned compiled TUN metadata.

    The proxy outbound may contain authentication and TLS transport settings,
    but cannot influence namespace routes, DNS, dial interface, or scripting.
    """
    try:
        contract = proxy_contract_module()
        index = int(iface.removeprefix('vrpx'))
        expected, _, address = contract.tunnel_config(None, index)
        inbound = expected['inbounds'][0]
        if (not isinstance(config, dict) or set(config) != {'log', 'inbounds', 'outbounds', 'route'}
                or config['inbounds'] != [inbound]
                or config['route'] != {'final':'tunnel'}
                or not isinstance(config['outbounds'], list) or len(config['outbounds']) != 1
                or config['log'] != {'level':'warn', 'timestamp':True}
                or peer['addresses'] != [address] or peer['mtu'] != 1500
                or peer['allowed'] != ['0.0.0.0/0']):
            die('unsafe composite proxy TUN configuration')
        outbound = config['outbounds'][0]
        contract.validate_outbound(outbound)
        expected, _, _ = contract.tunnel_config(outbound, index)
        if contract.canonical_json(config) != contract.canonical_json(expected):
            die('unsafe composite proxy configuration')
        contract.validate_endpoint_network(outbound, peer['network'])
        if (outbound['server'] != peer['endpoint'] or outbound['server_port'] != peer['port']):
            die('unsafe composite proxy endpoint mismatch')
        return True
    except (ValueError, TypeError, KeyError, AttributeError, IndexError) as exc:
        die('unsafe composite proxy configuration')


def host_forward_rules(connections, host_iface, tag):
    """Single source of per-transport host FORWARD permission generation."""
    rules = []
    for peer in connections.values():
        for proto in ('tcp', 'udp'):
            if peer['network'] not in (proto, 'both'):
                continue
            endpoint, port = peer['endpoint'], str(peer['port'])
            rules.append(('insert', 'rule', 'inet', 'filter', 'forward',
                          'iifname', host_iface, 'ip', 'daddr', endpoint, proto, 'dport', port,
                          'counter', 'accept', 'comment', f'"{tag}:{proto}:{port}:out"'))
            rules.append(('insert', 'rule', 'inet', 'filter', 'forward',
                          'oifname', host_iface, 'ip', 'saddr', endpoint, proto, 'sport', port,
                          'ct', 'state', 'established,related', 'counter', 'accept', 'comment',
                          f'"{tag}:{proto}:{port}:back"'))
    return rules


def assert_backends_alive(proxy_processes, awg_processes):
    if any(proc.poll() is not None for proc in proxy_processes):
        die('sing-box process exited unexpectedly')
    if any(proc.poll() is not None for proc in awg_processes):
        die('AmneziaWG process exited unexpectedly')


START_EVENT = re.compile(rb'[+-][0-9]{4} [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} INFO sing-box started \([0-9]+(?:\.[0-9]+)?s\)')


def scan_proxy_start(stream, started):
    """Recognize only a complete native event; continuously discard logs."""
    try:
        with stream:
            truncated = False
            while not started.is_set():
                line = stream.readline(4096)
                if not line:
                    return
                complete = line.endswith(b'\n')
                if complete and not truncated and START_EVENT.fullmatch(line[:-1]):
                    started.set()
                    break
                truncated = not complete
            while stream.read(65536):
                pass
    except OSError:
        # No raw diagnostics. Missing event causes the existing startup failure.
        pass


def start_proxy(peer, iface, wan_iface, ip, singbox, created, proxy_processes, *, captured, readers):
    """Start sing-box on a pre-authorized TUN without changing route tables.

    Pass a sealed in-memory config to avoid mutable user-owned config paths at
    the root execution boundary. Bind upstream dialing to the WAN veth.
    """
    # Production passes the object captured and validated before network effects.
    config = captured
    validate_proxy_runtime_config(config, peer, iface)
    config['route']['default_interface'] = wan_iface
    # Root-owned final config is checked and run with the same INFO threshold.
    config['log']['level'] = 'info'
    encoded = (json.dumps(config, ensure_ascii=False, sort_keys=True)+'\n').encode('utf-8')
    if len(encoded) > 65536:
        die('oversized composite sing-box runtime configuration')
    if not hasattr(os, 'memfd_create'):
        die('Linux memfd unavailable for immutable sing-box configuration')
    fd = os.memfd_create('vpn-route-composite-sing-box', os.MFD_ALLOW_SEALING)
    try:
        os.write(fd, encoded)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK |
                    fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
        fdpath = f'/proc/self/fd/{fd}'
        cmd_result = subprocess.run([singbox, 'check', '-c', fdpath], pass_fds=(fd,),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if cmd_result.returncode != 0:
            die('sing-box rejected composite TUN config')
        proc = subprocess.Popen([singbox, '--disable-color', 'run', '-c', fdpath], pass_fds=(fd,),
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        proxy_processes.append(proc)
        # The validated interface name belongs to this backend in the owned
        # namespace. Register it before constructing/starting its reader:
        # the native process may already have created the TUN.
        created.append(iface)
    finally:
        os.close(fd)
    try:
        started = threading.Event()
        reader = threading.Thread(target=scan_proxy_start, args=(proc.stdout, started), daemon=True)
        # Register before start so interruption cannot lose a started reader.
        readers.append(reader)
        reader.start()
    except RuntimeError:
        die('backend output reader startup failed')
    for _ in range(100):
        if proc.poll() is not None:
            die('sing-box exited before TUN initialization')
        if (started.is_set() and cmd(ip, 'link', 'show', 'dev', iface, check=False).returncode == 0
                and proc.poll() is None):
            return
        time.sleep(0.1)
    die('sing-box TUN initialization timed out')


def first_uncovered_route(destinations, allowed_ips):
    return policy_contract_module().first_uncovered_route(destinations, allowed_ips)


def guard_script(ifaces, connections, wan_iface, split_role, split_routes, dns_paths):
    """Emit fail-closed policy and interface/route anti-failover constraints.

    A vanished corporate route must NEVER silently fall through to the
    personal VPN default route. DNS server exceptions are constrained to the
    named DNS tunnel even if they overlap a split CIDR.
    """
    lines = ['table inet vpn_route_guard {',
             ' chain output { type filter hook output priority 50; policy drop;',
             ' oifname "lo" accept']
    # Mirror the working standalone sing-box guard.  The system TUN stack
    # can hand TCP flows to a local socket via DNAT before nft's output hook.
    # A route lookup can still report the TUN oif for such packets: permit
    # only packets DNAT'ed to loopback, never arbitrary external traffic.
    if any(peer.get('kind') == 'proxy' for peer in connections.values()):
        lines.append(' ip daddr 127.0.0.1 ct status dnat counter accept')
    # An nft interval set scales to thousands of IPv4 destinations without
    # adding thousands of filter rules. The manifest has already normalized
    # and collapsed any overlapping/adjacent ranges.
    use_set = len(split_routes) > 32
    if use_set:
        destinations = ', '.join(map(str, split_routes))
        lines.insert(1, ' set split_dst { type ipv4_addr; flags interval; elements = { ' + destinations + ' }; }')
    # Exact resolver destinations override broad split CIDRs, but only through
    # the interface explicitly requested in the declarative policy.
    for address, role in sorted(dns_paths.items()):
        lines.append(f' ip daddr {address} oifname "{ifaces[role]}" accept')
        lines.append(f' ip daddr {address} drop')
    if use_set:
        lines.append(f' ip daddr @split_dst oifname "{ifaces[split_role]}" accept')
        lines.append(' ip daddr @split_dst drop')
    else:
        for route in sorted(split_routes, key=str):
            lines.append(f' ip daddr {route} oifname "{ifaces[split_role]}" accept')
            lines.append(f' ip daddr {route} drop')
    # No public/unmatched destination may be forced through the work tunnel,
    # even by an application binding an interface or after policy-route drift.
    lines.append(f' oifname "{ifaces[split_role]}" drop')
    default_role = next(role for role in ifaces if role != split_role)
    lines.append(f' oifname "{ifaces[default_role]}" accept')
    for peer in connections.values():
        for proto in ('tcp','udp'):
            if peer.get('network', 'udp') in (proto, 'both'):
                lines.append(f' oifname "{wan_iface}" ip daddr {peer["endpoint"]} {proto} dport {peer["port"]} accept')
    lines.extend([' }', '}'])
    return '\n'.join(lines) + '\n'


def start_tunnel(peer, iface, ip, wg, awg, awg_go, created, awg_processes):
    """Start a validated kernel-WG or userspace-AWG tunnel.

    The runtime protocol adapter does not own routes or firewall. That is the
    composite policy engine's responsibility for either backend.
    """
    is_awg = peer['kind'] == 'amneziawg'
    tool = awg if is_awg else wg
    if is_awg:
        process = subprocess.Popen([awg_go, '--foreground', iface],
                                   stdin=subprocess.DEVNULL)
        awg_processes.append(process)
        for _ in range(60):
            if process.poll() is not None:
                die(f'AmneziaWG process exited before readiness: {iface}')
            if (cmd(ip, 'link', 'show', 'dev', iface, check=False).returncode == 0
                    and cmd(awg, 'show', iface, 'endpoints', check=False).returncode == 0):
                break
            time.sleep(0.1)
        else:
            die(f'AmneziaWG interface not ready: {iface}')
    else:
        cmd(ip, 'link', 'add', 'dev', iface, 'type', 'wireguard')
    created.append(iface)
    cmd(tool, 'setconf', iface, peer['config'])
    # Verify that both backends actually applied the pinned endpoint
    # and AllowedIPs from the compiled, validated profile.
    actual = cmd(tool, 'show', iface, 'endpoints', capture=True).splitlines()
    if len(actual) != 1 or actual[0].split()[-1] != f'{peer["endpoint"]}:{peer["port"]}':
        die(f'{peer["kind"]} peer endpoint mismatch')
    actual_allowed = cmd(tool, 'show', iface, 'allowed-ips', capture=True).splitlines()
    if len(actual_allowed) != 1 or len(actual_allowed[0].split(None, 1)) != 2:
        die(f'Expected exactly one {peer["kind"]} peer')
    tokens = re.split(r'[,\s]+', actual_allowed[0].split(None, 1)[1].strip())
    live_networks = {str(network) for token in tokens if token
                     for network in [ipaddress.ip_network(token, strict=False)]
                     if network.version == 4}
    if live_networks != set(peer['allowed']):
        die(f'{peer["kind"]} AllowedIPs mismatch')
    for address in peer['addresses']:
        cmd(ip, '-4', 'addr', 'add', address, 'dev', iface)
    cmd(ip, 'link', 'set', 'dev', iface, 'mtu', str(peer['mtu']), 'up')


def apply_split_routes(ip, networks, iface):
    """Install many already-validated IPv4 routes with one iproute2 process.

    Never interpolate unvalidated values or execute a shell. The manifest
    validator canonicalizes network literals before calling this function.
    """
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', iface):
        die('invalid split interface')
    lines = []
    for network in networks:
        parsed = ipaddress.ip_network(str(network), strict=False)
        if parsed.version != 4 or parsed.prefixlen == 0 or str(parsed) != str(network):
            die('invalid split route')
        lines.append(f'route replace {parsed} dev {iface}')
    if not lines:
        die('missing split routes')
    subprocess.run([ip, '-4', '-batch', '-'], input='\n'.join(lines) + '\n',
                   text=True, check=True)



def dns_upstreams(dns):
    yield from dns['default_servers']
    for rule in dns['rules']:
        yield from rule['servers']


def doh_key(entry):
    return json.dumps(entry, sort_keys=True)


def dnsmasq_arguments(binary, dns, doh_ports=None):
    """Build a self-contained resolver invocation from validated policy data.

    No host dnsmasq.conf (which may refer to external interfaces, resolvers,
    or DHCP settings), and no PID file in the host's /run directory. The
    standalone --pid-file option is the documented way to disable PID files;
    --no-pid-file is NOT a dnsmasq option.
    """
    args = [binary, '--no-daemon', '--conf-file=/dev/null', '--no-resolv',
            '--no-hosts', '--no-poll', '--bind-interfaces',
            '--listen-address=127.0.0.1', '--port=53', '--pid-file',
            '--cache-size=500']
    def destination(entry):
        if isinstance(entry, str):
            return entry
        key = doh_key(entry)
        port = (doh_ports or {}).get(key, 1053)
        if type(port) is not int or not 1024 <= port <= 65535:
            die('invalid DoH local port')
        return f'127.0.0.1#{port}'
    for server in dns['default_servers']:
        args.append(f'--server={destination(server)}')
    for rule in dns['rules']:
        for suffix in rule['suffixes']:
            for server in rule['servers']:
                args.append(f'--server=/{suffix}/{destination(server)}')
    return args


def start_doh_forwarder(upstream):
    """Launch a dedicated, unprivileged loopback relay with pinned bootstrap."""
    binary = os.environ['VPN_ROUTE_PYTHON']
    forwarder = os.environ['VPN_ROUTE_DOH_FORWARDER']
    ca_file = os.environ['VPN_ROUTE_DOH_CA_FILE']
    proc = subprocess.Popen(
        [binary, '-I', '-B', forwarder, json.dumps(upstream, sort_keys=True)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=None,
        env={'VPN_ROUTE_DOH_CA_FILE': ca_file, 'LANG': 'C'},
        user=65534, group=65534, extra_groups=())
    ready, _, _ = select.select([proc.stdout], [], [], 5.0)
    if not ready:
        proc.terminate()
        try: proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill(); proc.wait()
        die('DoH forwarder failed to announce readiness')
    line = proc.stdout.readline().decode('ascii', errors='replace').strip()
    proc.stdout.close()
    match = re.fullmatch(r'READY ([0-9]{4,5})', line)
    if not match or proc.poll() is not None:
        proc.terminate()
        proc.wait(timeout=3)
        die('DoH forwarder exited before readiness: ' + line[:80])
    port = int(match.group(1))
    if not 1024 <= port <= 65535:
        proc.terminate(); proc.wait(timeout=3)
        die('DoH forwarder returned invalid port')
    return proc, port


def preflight_dnsmasq(args):
    """Reject invalid resolver options before installing any network state."""
    try:
        cmd(*args, '--test', capture=True)
    except subprocess.CalledProcessError as exc:
        die('DNS forwarder rejected its configuration: '
            + (exc.stderr or exc.stdout or str(exc)).strip())


def validate_compiled_config_files(connections, directory, invoking_uid):
    """Validate owned compiled files independently of JSON key order.

    The legacy root entrypoint still admits exactly two roles. This bounded
    file-binding check also supports future N-role manifests; it does not
    authorize execution or establish immutable captured bytes by itself.
    """
    if (not isinstance(connections, dict)
            or not 1 <= len(connections) <= policy_contract_module().MAX_CONNECTIONS):
        die('invalid compiled VPN configuration metadata')
    for peer in connections.values():
        if not isinstance(peer, dict) or peer.get('kind') not in ('wireguard', 'amneziawg', 'proxy'):
            die('invalid compiled VPN configuration metadata')
    seen = set()
    indices = {}
    for role, peer in connections.items():
        if not isinstance(peer.get('config'), str):
            die('invalid compiled VPN configuration metadata')
        conf = Path(peer['config'])
        match = re.fullmatch(r'(wg|px)-(0|[1-9][0-9]{0,3})\.(conf|json)', conf.name)
        if (conf.parent != directory or not match
                or (match[1], match[3]) not in (('wg', 'conf'), ('px', 'json'))
                or int(match[2]) >= len(connections)
                or conf.name in seen or conf.is_symlink() or not conf.is_file()
                or conf.stat().st_uid != int(invoking_uid)
                or (conf.stat().st_mode & 0o777) != 0o600
                or conf.stat().st_size > 65536):
            die('unsafe compiled VPN configuration')
        if (peer['kind'] == 'proxy') != (match[1] == 'px'):
            die('compiled VPN configuration kind/path mismatch')
        seen.add(conf.name)
        indices[role] = int(match[2])
    if set(indices.values()) != set(range(len(connections))):
        die('missing or duplicated compiled VPN configuration')
    return indices



def validate_general_manifest(plan, directory, invoking_uid):
    """Independently verify version-2 data before any privileged effects.

    This does NOT authorize application admission. The v2 runtime path remains
    disabled until native guard, PBR, DNS, Direct and lifecycle are installed.
    Every configuration is captured once, after owned-file validation; the
    caller must consume these captured bytes, never reopen user-owned files.
    """
    contract = policy_contract_module()
    proxy_contract = proxy_contract_module()
    if (not isinstance(plan, dict)
            or set(plan) != {'version', 'default', 'routing', 'connections', 'dns'}
            or type(plan['version']) is not int or plan['version'] != 2):
        die('invalid v2 manifest structure')
    connections = plan['connections']
    if (not isinstance(connections, dict)
            or not 1 <= len(connections) <= contract.MAX_CONNECTIONS
            or any(not isinstance(role, str) or not contract.ID.fullmatch(role)
                   for role in connections)):
        die('invalid v2 manifest connections')
    if not isinstance(plan['routing'], dict) or plan['default'] != plan['routing'].get('default'):
        die('inconsistent v2 manifest default')
    try:
        routing = contract.validate_normalized_routing(connections, plan['routing'])
    except (ValueError, KeyError, TypeError) as exc:
        die('unsafe normalized routing: ' + str(exc))
    indices = validate_compiled_config_files(connections, directory, invoking_uid)
    captured = {}
    proxies = {}
    endpoint_tuples = set()
    connected_networks = []
    for role, peer in connections.items():
        required = {'kind', 'config', 'endpoint', 'port', 'network',
                    'addresses', 'mtu', 'allowed', 'dns', 'index'}
        if not isinstance(peer, dict) or set(peer) != required:
            die('invalid v2 peer metadata')
        if type(peer['index']) is not int or peer['index'] != indices[role]:
            die('v2 index does not match compiled file')
        if (peer['kind'] not in ('wireguard', 'amneziawg', 'proxy')
                or peer['network'] not in (
                    ('tcp', 'udp', 'both') if peer['kind'] == 'proxy' else ('udp',))
                or type(peer['port']) is not int or not 1 <= peer['port'] <= 65535):
            die('invalid v2 backend or port')
        try:
            address = ipaddress.ip_address(peer['endpoint'])
            if (address.version != 4 or str(address) != peer['endpoint']
                    or address.is_loopback or address.is_link_local
                    or address.is_multicast or address.is_unspecified):
                raise ValueError('bad endpoint')
            if (not isinstance(peer['addresses'], list)
                    or not 1 <= len(peer['addresses']) <= 8
                    or not isinstance(peer['allowed'], list)
                    or not 1 <= len(peer['allowed']) <= 4096
                    or not isinstance(peer['dns'], list) or len(peer['dns']) > 8
                    or type(peer['mtu']) is not int or not 576 <= peer['mtu'] <= 1500):
                raise ValueError('invalid peer network metadata')
            parsed_addresses = [ipaddress.ip_interface(value) for value in peer['addresses']]
            allowed_ips = [ipaddress.ip_network(value, strict=False)
                           for value in peer['allowed']]
            if (any(addr.version != 4 or str(addr) != value
                    for addr, value in zip(parsed_addresses, peer['addresses']))
                    or any(net.version != 4 or str(net) != value
                           for net, value in zip(allowed_ips, peer['allowed']))):
                raise ValueError('noncanonical peer addresses or AllowedIPs')
            for addr in parsed_addresses:
                if any(addr.network.overlaps(other) for other in connected_networks):
                    raise ValueError('overlapping connected tunnel subnet')
                connected_networks.append(addr.network)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            die('invalid v2 interface network: ' + str(exc))
        endpoint = (peer['endpoint'], peer['port'], peer['network'])
        if endpoint in endpoint_tuples:
            die('duplicated v2 VPN transport')
        endpoint_tuples.add(endpoint)
        data = proxy_contract.capture_private_file(
            Path(peer['config']), int(invoking_uid), 65536)
        captured[role] = data
        if peer['kind'] == 'proxy':
            config = proxy_contract.strict_json(data)
            validate_proxy_runtime_config(config, peer, f"vrpx{indices[role]}")
            proxies[role] = config
        else:
            # WG/AWG setconf input must be the same captured bytes that root
            # has validated; a subsequent mutable filename read is unsafe.
            try:
                content = data.decode('utf-8')
            except UnicodeDecodeError:
                die('invalid compiled tunnel encoding')
            lines = [line.strip() for line in content.splitlines()
                     if line.strip() and not line.lstrip().startswith(('#', ';'))]
            if lines.count('[Interface]') != 1 or lines.count('[Peer]') != 1:
                die('invalid compiled VPN section count')
            keys = {}
            section = ''
            for line in lines:
                if line in ('[Interface]', '[Peer]'):
                    section = line
                    continue
                if '=' not in line or section not in ('[Interface]', '[Peer]'):
                    die('invalid compiled VPN directive')
                key, value = (part.strip() for part in line.split('=', 1))
                if not key or not value or (section, key.lower()) in keys:
                    die('duplicate or empty compiled VPN directive')
                keys[(section, key.lower())] = value
            if (keys.get(('[Peer]', 'endpoint')) != f"{peer['endpoint']}:{peer['port']}"
                    or not keys.get(('[Interface]', 'privatekey'))
                    or not keys.get(('[Peer]', 'publickey'))):
                die('v2 tunnel endpoint/private/public key mismatch')
            try:
                real_allowed = [str(ipaddress.ip_network(v.strip(), strict=False))
                                for v in keys[('[Peer]', 'allowedips')].split(',')]
            except (ValueError, KeyError):
                die('invalid compiled AllowedIPs')
            if real_allowed != peer['allowed']:
                die('compiled AllowedIPs do not match manifest')
            if any(k[1] in ('preup', 'postup', 'predown', 'postdown', 'address',
                           'dns', 'mtu', 'table', 'saveconfig')
                   for k in keys):
                die('unsafe compiled tunnel directive')
    if '0.0.0.0/0' not in connections[routing['default']]['allowed']:
        die('v2 default requires full IPv4 AllowedIPs')
    protected = {peer['endpoint'] for peer in connections.values()}
    for role, routes in routing['static_routes'].items():
        if role != contract.HOST:
            if first_uncovered_route(routes, connections[role]['allowed']) is not None:
                die('v2 static route is outside selected AllowedIPs')
        for route in routes:
            network = ipaddress.ip_network(route)
            if (any(ipaddress.ip_address(value) in network for value in protected)
                    or any(network.overlaps(other) for other in connected_networks)):
                die('v2 static route overlaps protected/connected network')
    for role, suffixes in routing['domain_routes'].items():
        if (role != contract.HOST and suffixes
                and '0.0.0.0/0' not in connections[role]['allowed']):
            die('v2 dynamic route requires full IPv4 AllowedIPs')
    try:
        dns, paths = dns_contract_module().normalize_policy(
            plan['dns'], connections, routing['default'], proxy_configs=proxies)
    except (ValueError, KeyError, TypeError) as exc:
        die('unsafe v2 DNS policy: ' + str(exc))
    if dns != plan['dns']:
        die('noncanonical compiled v2 DNS policy')
    for addr, role in paths.items():
        for other, networks in routing['static_routes'].items():
            if other != role and any(ipaddress.ip_address(addr) in ipaddress.ip_network(net)
                                     for net in networks):
                die('v2 DNS pin conflicts with explicit payload route')
    return {'routing': routing, 'dns_paths': paths,
            'indices': indices, 'captured': captured, 'proxies': proxies}


def cleanup_runtime(marker_command, ready_file, guard_installed, nft, ip, wan_iface,
                    host, tag, created, processes, readers, *, owned_host_table=None):
    """Best-effort scoped teardown; report failures without skipping later actions."""
    failed = False

    def attempt(action, reason):
        nonlocal failed
        try:
            action()
            return True
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            failed = True
            print('vpn-route composite: ' + reason, file=sys.stderr)
            return False

    attempt(lambda: subprocess.run(marker_command + [sys.executable, '-I', '-c',
            'from pathlib import Path; import sys; Path(sys.argv[1]).unlink(missing_ok=True)',
            str(ready_file)], check=True), 'unable to revoke helper readiness')
    if guard_installed:
        def close_egress():
            try:
                cmd(nft, 'insert', 'rule', 'inet', 'vpn_route_guard', 'output',
                    'counter', 'drop', 'comment', '"vpn-route:teardown"')
            except (OSError, subprocess.SubprocessError):
                # WAN-down alone does not close already established VPN links.
                # Close every owned tunnel as well before releasing host grants.
                for iface in created:
                    cmd(ip, 'link', 'set', 'dev', iface, 'down', check=False)
                cmd(ip, 'link', 'set', 'dev', wan_iface, 'down')
        attempt(close_egress, 'namespace egress closure unconfirmed')

    # Remove the scoped WAN exceptions before waiting on any backend.
    def remove_forwarding():
        ruleset = json.loads(host(nft, '-j', '-a', 'list', 'chain', 'inet', 'filter', 'forward', capture=True))
        for item in ruleset.get('nftables', []):
            rule = item.get('rule', {})
            if str(rule.get('comment', '')).startswith(tag+':'):
                attempt(lambda: host(nft, 'delete', 'rule', 'inet', 'filter', 'forward',
                                    'handle', str(rule['handle'])), 'scoped forwarding cleanup failed')
    if guard_installed:
        attempt(remove_forwarding, 'scoped forwarding cleanup failed')
    if owned_host_table is not None:
        # Host-side independent INPUT/FORWARD barrier is session-owned; it
        # must not survive the veth or a subsequent namespace allocation.
        if not re.fullmatch(r'vrh_vr[0-9a-f]{6}_u[0-9]+', owned_host_table):
            failed = True
        else:
            attempt(lambda: host(nft, 'delete', 'table', 'inet', owned_host_table),
                    'owned Host boundary cleanup failed')

    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    for proc in processes:
        if proc is not None:
            attempt(lambda: stop(proc), 'backend cleanup failed')
    for reader in readers:
        try:
            reader.join(timeout=3)
            incomplete = reader.is_alive()
        except RuntimeError:
            # Thread.start may have failed before the thread was launched.
            # Do not let join failure skip other readers or interface cleanup.
            incomplete = True
        if incomplete:
            failed = True
            print('vpn-route composite: backend output cleanup incomplete', file=sys.stderr)
    for iface in reversed(created):
        def remove_interface():
            if cmd(ip, 'link', 'show', 'dev', iface, check=False).returncode == 0:
                cmd(ip, 'link', 'del', 'dev', iface)
        attempt(remove_interface, 'interface cleanup failed')
    if failed:
        die('runtime cleanup incomplete')



def scoped_transport_forward_rules(connections, host_iface, host_index,
                                   wan_source, tag):
    """Narrow transport grants for a verified session, never wildcard transit."""
    rules = []
    for peer in connections.values():
        for proto in ('tcp', 'udp'):
            if peer['network'] not in (proto, 'both'):
                continue
            endpoint, port = peer['endpoint'], str(peer['port'])
            rules.append(('insert', 'rule', 'inet', 'filter', 'forward',
                          'iif', str(host_index), 'iifname', host_iface,
                          'ip', 'saddr', wan_source,
                          'ip', 'daddr', endpoint, proto, 'dport', port,
                          'ct', 'status', 'dnat', 'counter', 'drop',
                          'comment', f'"{tag}:{proto}:{port}:dnat"'))
            rules.append(('insert', 'rule', 'inet', 'filter', 'forward',
                          'iif', str(host_index), 'iifname', host_iface,
                          'ip', 'saddr', wan_source,
                          'ip', 'daddr', endpoint, proto, 'dport', port,
                          'counter', 'accept',
                          'comment', f'"{tag}:{proto}:{port}:out"'))
            rules.append(('insert', 'rule', 'inet', 'filter', 'forward',
                          'oif', str(host_index), 'oifname', host_iface,
                          'ip', 'daddr', wan_source,
                          'ip', 'saddr', endpoint, proto, 'sport', port,
                          'ct', 'state', 'established,related', 'counter', 'accept',
                          'comment', f'"{tag}:{proto}:{port}:back"'))
    return rules


def general_runtime_main(plan, directory, invoking_uid, namespace, host):
    """v2 static-only N VPN, admitted only after complete root validation.

    Domain routes and Host directions are not admitted by this stage. Future
    slices must provide their own native acceptance before widening admission.
    Legacy v1 executor is unchanged.
    """
    verified = validate_general_manifest(plan, directory, invoking_uid)
    routing = verified['routing']
    # C06 v2 uses the same canonical classifier/guard for static and
    # DNS-learned routes, including explicitly selected Host. The Host
    # authority is restricted to this namespace and revoked at teardown.
    connections = plan['connections']
    ip = os.environ['VPN_ROUTE_IP']
    nft = os.environ['VPN_ROUTE_NFT']
    wg = os.environ['VPN_ROUTE_WG']
    awg = os.environ['VPN_ROUTE_AWG']
    awg_go = os.environ['VPN_ROUTE_AMNEZIAWG_GO']
    singbox = os.environ['VPN_ROUTE_SINGBOX']
    dnsmasq = os.environ['VPN_ROUTE_DNSMASQ']
    nsenter = os.environ['VPN_ROUTE_NSENTER']
    native = native_policy_module()
    def valid_ipv4(value):
        try:
            ip_obj = ipaddress.ip_address(value)
            if ip_obj.version != 4 or str(ip_obj) != value:
                raise ValueError('not canonical IPv4')
        except ValueError:
            die('invalid vopono WAN IPv4 address')
        return value

    wan = cmd(ip, '-o', '-4', 'route', 'show', 'default', capture=True)
    match = re.search(r'\bvia\s+(\S+)\s+dev\s+([\w.-]+)', wan)
    if not match:
        die('missing vopono namespace WAN route')
    gateway, wan_iface = match.groups()
    valid_ipv4(gateway)
    native.validate_interface(wan_iface)
    addresses = json.loads(cmd(ip, '-j', '-4', 'addr', 'show', 'dev', wan_iface,
                               capture=True))
    if len(addresses) != 1:
        die('unrecognized namespace WAN interface')
    own_addresses = [item['local'] for item in addresses[0].get('addr_info', [])
                     if item.get('family') == 'inet' and item.get('scope') == 'global']
    if len(own_addresses) != 1:
        die('unrecognized namespace WAN source')
    wan_source = valid_ipv4(own_addresses[0])
    own_link = cmd(ip, '-o', 'link', 'show', 'dev', wan_iface, capture=True)
    match = re.search(r'@if(\d+):', own_link)
    if not match:
        die('missing namespace veth peer')
    host_index = int(match.group(1))
    host_links = host(ip, '-j', 'link', 'show', capture=True)
    matches = [link for link in json.loads(host_links) if link['ifindex'] == host_index]
    if len(matches) != 1:
        die('missing host veth peer identity')
    host_iface = native.validate_interface(matches[0]['ifname'])
    if f'link-netns {namespace}' not in host(ip, '-d', '-o', 'link', 'show',
                                             'dev', host_iface, capture=True):
        die('host veth belongs to another namespace')
    host(nft, '-j', 'list', 'chain', 'inet', 'filter', 'forward', capture=True)
    # Native interface identity uses validated, explicit config indices.
    ifaces = {
        role: (f'vrpx{peer["index"]}' if peer['kind'] == 'proxy'
               else f'vrag{namespace[5:11]}{peer["index"]}' if peer['kind'] == 'amneziawg'
               else f'vrwg{peer["index"]}')
        for role, peer in connections.items()
    }
    spec = native.build(connections, routing, ifaces, wan_iface, wan_source,
                        gateway, verified['dns_paths'])
    # The vopono WAN connected network must not be captured by payload
    # routing; endpoint and DNS transport must never resolve to the gateway.
    wan_info = addresses[0]['addr_info'][0]
    wan_connected = ipaddress.ip_interface(
        wan_source + '/' + str(wan_info['prefixlen'])).network
    if (any(ipaddress.ip_network(cidr).overlaps(wan_connected)
            for routes in routing['static_routes'].values() for cidr in routes)
            or any(ipaddress.ip_address(peer['endpoint']) == ipaddress.ip_address(gateway)
                   for peer in connections.values())
            or gateway in verified['dns_paths']):
        die('C06 payload/endpoint/DNS overlaps vopono WAN control network')
    # A Host direction uses only a pre-existing, verified host route and
    # selected uplink. No global default route, firewall base-chain, or NAT
    # setting is modified.
    host_table = None
    host_scope = None
    if spec['has_static_direct'] or spec['has_dynamic_direct']:
        def select_host_uplink(destination):
            lookup = host(ip, '-4', 'route', 'get', destination, capture=True)
            match = re.search(r'\bdev\s+([A-Za-z0-9_.-]{1,15})\b', lookup)
            if not match:
                die('Host route unavailable for explicit Direct policy')
            uplink = native.validate_interface(match.group(1))
            if uplink == host_iface:
                die('Host direction resolves into its own session veth')
            return uplink

        # No synthetic public-address probe to choose the host default:
        # the user's configured host default route is authoritative.
        host_default = None
        if spec['has_dynamic_direct']:
            defaults = host(ip, '-4', 'route', 'show', 'default', capture=True).splitlines()
            if len(defaults) != 1:
                die('Dynamic Direct requires one unambiguous host default uplink')
            match = re.search(r'\bdev\s+([A-Za-z0-9_.-]{1,15})\b', defaults[0])
            if not match:
                die('Dynamic Direct host default has no interface')
            host_default = native.validate_interface(match.group(1))
            if host_default == host_iface:
                die('Host default routes back into session namespace')
        static_paths = []
        for cidr in routing['static_routes'].get(native.HOST, []):
            network = ipaddress.ip_network(cidr)
            sample = network.network_address
            if network.num_addresses > 1:
                sample += 1
            static_paths.append((cidr, select_host_uplink(str(sample))))
        host_table = ('vrh_vr' + namespace[5:11] + '_u' + invoking_uid)
        host_scope = native.build_host_transit(
            host_table, host_iface, host_index, wan_source, connections,
            static_paths, host_default,
            session_tag=f'vpn-route:{namespace}:host')
    dns_args = dnsmasq_arguments(dnsmasq, plan['dns'])
    # Native feasibility confirmed no-new-privs and a narrow bounding set.
    dns_args[1] = '--keep-in-foreground'
    dns_args.extend(['--user=' + pwd.getpwuid(65534).pw_name,
                     '--group=' + grp.getgrgid(65534).gr_name])
    preflight_dnsmasq(dns_args)
    dns_cmd = [os.environ['VPN_ROUTE_SETPRIV'],
               '--bounding-set=-all,+net_admin,+net_bind_service,+setuid,+setgid',
               '--inh-caps=-all', '--ambient-caps=-all', '--no-new-privs',
               *dns_args]
    tag = f'vpn-route:{namespace}'
    created, proxy_processes, awg_processes, doh_processes = [], [], [], []
    readers = []
    dns_process = None
    guard_installed = False
    host_table_installed = False
    ready_file = directory / 'helper-ready'
    marker_command = [os.environ['VPN_ROUTE_SETPRIV'], '--reuid', invoking_uid,
                      '--regid', os.environ['SUDO_GID'], '--clear-groups',
                      '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all',
                      '--no-new-privs']
    def terminate(signum, _frame):
        raise InterruptedError(f'signal {signum}')
    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    # The backend bytes were captured and independently validated before
    # effects. The native setconf sees only root-owned immutable snapshots.
    with tempfile.TemporaryDirectory(prefix='vpn-route-backends-', dir='/run') as private:
        native_peers = {}
        for role, peer in connections.items():
            copy = dict(peer)
            if peer['kind'] != 'proxy':
                path = Path(private) / f'backend-{peer["index"]}.conf'
                path.write_bytes(verified['captured'][role])
                path.chmod(0o600)
                copy['config'] = str(path)
            native_peers[role] = copy
        try:
            subprocess.run([nft, '-f', '-'], input=spec['nft'], text=True, check=True)
            guard_installed = True
            for peer in connections.values():
                cmd(ip, '-4', 'route', 'replace', peer['endpoint'] + '/32',
                    'via', gateway, 'dev', wan_iface, 'src', wan_source)
            # No wildcard host permission: only endpoint tuple and actual veth.
            for rule in scoped_transport_forward_rules(
                    connections, host_iface, host_index, wan_source, tag):
                host(nft, *rule)
            for role, peer in native_peers.items():
                if peer['kind'] == 'proxy':
                    start_proxy(peer, ifaces[role], wan_iface, ip, singbox,
                                created, proxy_processes,
                                captured=verified['proxies'][role], readers=readers)
                else:
                    start_tunnel(peer, ifaces[role], ip, wg, awg, awg_go,
                                 created, awg_processes)
            cmd(ip, '-4', 'route', 'replace', 'default',
                'dev', ifaces[routing['default']])
            # Static CIDRs are canonical and disjoint, checked at root.
            for parts in spec['static_routes']:
                cmd(ip, '-4', *parts)
            if spec['dynamic']:
                # Independent startup-FIB seed: a dummy device cannot reach
                # Host or a VPN. Its route loses to the healthy VPN default
                # and remains available solely to enter the nft route hook
                # when the actual default link goes down.
                if cmd(ip, 'link', 'show', 'dev', native.DUMMY_NAME,
                       check=False).returncode == 0:
                    die('unowned C06 dummy interface already exists')
                cmd(ip, 'link', 'add', 'name', native.DUMMY_NAME, 'type', 'dummy')
                created.append(native.DUMMY_NAME)
                cmd(ip, 'link', 'set', 'dev', native.DUMMY_NAME, 'up')
                sysctl = Path('/proc/sys/net/ipv4/conf') / ifaces[routing['default']] / 'ignore_routes_with_linkdown'
                if not sysctl.is_file():
                    die('kernel lacks required linkdown isolation')
                sysctl.write_text('1')
                cmd(ip, '-4', 'route', 'replace', 'default', 'dev', native.DUMMY_NAME,
                    'src', wan_source, 'metric', '32760')
                # A session owns all tables/rule priorities in this namespace.
                # Any collision is a native capability error, not permission
                # to mutate unrelated rules or choose a fallback table.
                for parts in spec['dynamic_routes']:
                    cmd(ip, '-4', *parts)
            for address, role in verified['dns_paths'].items():
                cmd(ip, '-4', 'route', 'replace', address + '/32',
                    'dev', ifaces[role])
            ports = {}
            for server in dns_upstreams(plan['dns']):
                if isinstance(server, dict) and doh_key(server) not in ports:
                    process, port = start_doh_forwarder(server)
                    doh_processes.append(process)
                    ports[doh_key(server)] = port
            dns_args = dnsmasq_arguments(dnsmasq, plan['dns'], ports)
            dns_args.extend(spec['dns_flags'])
            dns_args[1] = '--keep-in-foreground'
            dns_args.extend(['--user=' + pwd.getpwuid(65534).pw_name,
                             '--group=' + grp.getgrgid(65534).gr_name])
            preflight_dnsmasq(dns_args)
            dns_process = subprocess.Popen(dns_cmd[:5] + dns_args,
                                           stdin=subprocess.DEVNULL)
            time.sleep(0.2)
            if dns_process.poll() is not None:
                die('C06 DNS process failed before admission')
            assert_backends_alive(proxy_processes, awg_processes)
            if any(proc.poll() is not None for proc in doh_processes):
                die('C06 DoH relay exited before admission')
            if host_scope:
                # The namespace classifier, final guard, routes and resolver
                # are already installed and alive before Host transit opens.
                host_install = [nsenter, '--net=/proc/1/ns/net', '--', nft, '-f', '-']
                subprocess.run(host_install, input=host_scope['nft'], text=True, check=True)
                host_table_installed = True
                for rule in host_scope['forward_rules']:
                    host(nft, *rule)
            # The root-controlled marker is created after full native setup.
            subprocess.run(marker_command + [sys.executable, '-I', '-c',
                           'import os,sys; from pathlib import Path; '
                           'os.umask(0o077); Path(sys.argv[1]).touch(mode=0o600)',
                           str(ready_file)], check=True)
            while True:
                assert_backends_alive(proxy_processes, awg_processes)
                if (dns_process.poll() is not None
                        or any(proc.poll() is not None for proc in doh_processes)):
                    die('C06 resolver or relay exited unexpectedly')
                ready, _, _ = select.select([sys.stdin.buffer], [], [], 0.5)
                if ready:
                    sys.stdin.buffer.read(1)
                    break
        finally:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            cleanup_runtime(marker_command, ready_file, guard_installed, nft, ip,
                            wan_iface, host, tag, created,
                            [dns_process] + list(reversed(doh_processes + proxy_processes + awg_processes)),
                            readers, owned_host_table=host_table if host_table_installed else None)


def main():
    if len(sys.argv) != 6 or sys.argv[1] != 'composite' or os.geteuid() != 0:
        die('usage: composite-privileged composite CONFIG none 1 both')
    _, _, filename, ip_arg, port_arg, network = sys.argv
    if (ip_arg, port_arg, network) != ('none', '1', 'both'):
        die('unexpected composite arguments')
    invoking_uid = os.environ.get('SUDO_UID', '')
    if not invoking_uid.isdecimal() or not invoking_uid or int(invoking_uid) == 0:
        die('invalid sudo identity')
    ip = os.environ['VPN_ROUTE_IP']; wg = os.environ['VPN_ROUTE_WG']
    nft = os.environ['VPN_ROUTE_NFT']; nsenter = os.environ['VPN_ROUTE_NSENTER']
    dnsmasq = os.environ['VPN_ROUTE_DNSMASQ']
    awg = os.environ['VPN_ROUTE_AWG']
    awg_go = os.environ['VPN_ROUTE_AMNEZIAWG_GO']
    singbox = os.environ['VPN_ROUTE_SINGBOX']

    def host(*args, capture=False):
        return cmd(nsenter, '--net=/proc/1/ns/net', '--', *args, capture=capture)

    if cmd('readlink', '/proc/self/ns/net', capture=True) == cmd('readlink', '/proc/1/ns/net', capture=True):
        die('refusing host network namespace')
    namespace = cmd(ip, 'netns', 'identify', str(os.getpid()), capture=True).splitlines()[0]
    if not re.fullmatch(r'vo_vr[0-9a-f]{6}-u'+re.escape(invoking_uid), namespace):
        die('unexpected or unowned namespace')
    file = Path(filename)
    if (file.name != 'composite.json' or file.is_symlink() or not file.is_file()
            or file.stat().st_uid != int(invoking_uid) or (file.stat().st_mode & 0o777) != 0o600
            or file.stat().st_size > 1024 * 1024):
        die('unsafe runtime manifest')
    directory = file.parent
    if directory.is_symlink() or directory.stat().st_uid != int(invoking_uid) or (directory.stat().st_mode & 0o777) != 0o700:
        die('unsafe runtime directory')
    contract = proxy_contract_module()
    plan = contract.strict_json(contract.capture_private_file(file, int(invoking_uid), 1024 * 1024))
    if isinstance(plan, dict) and type(plan.get('version')) is int and plan['version'] == 2:
        return general_runtime_main(plan, directory, invoking_uid, namespace, host)
    if set(plan) != {'version','default','split','routes','connections','dns'} or type(plan['version']) is not int or plan['version'] != 1:
        die('invalid manifest keys')
    connections = plan['connections']
    if not isinstance(connections, dict) or len(connections) != 2 or plan['default'] not in connections or plan['split'] not in connections or plan['default'] == plan['split']:
        die('invalid connection roles')
    if (not isinstance(plan['routes'], list) or not 1 <= len(plan['routes']) <= 4096
            or any(not isinstance(route, str) for route in plan['routes'])):
        die('invalid routes')
    if len(set(plan['routes'])) != len(plan['routes']):
        die('duplicate route')
    # Independently validate the untrusted legacy manifest with shared policy.
    try:
        normalized = policy_contract_module().normalize_routing(connections, {
            'default': plan['default'],
            'rules': [{'via': plan['split'], 'destinations': plan['routes']}],
        })
    except ValueError as exc:
        die('invalid route: ' + str(exc))
    if normalized['static_routes'][plan['split']] != plan['routes']:
        die('routes must be canonical non-overlapping CIDRs')
    routes = [ipaddress.ip_network(route) for route in plan['routes']]
    dns = plan['dns']
    def valid_ip(value):
        addr = ipaddress.ip_address(value)
        if addr.version != 4 or addr.is_multicast or addr.is_loopback or addr.is_unspecified or addr.is_link_local or str(addr) != value:
            die('invalid IP address')
        return value
    validate_compiled_config_files(connections, directory, invoking_uid)
    ifaces = {}
    captured_proxies = {}
    for i, (role, peer) in enumerate(connections.items()):
        if (not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', role)
                or set(peer) != {'kind', 'config', 'endpoint', 'port', 'network', 'addresses', 'mtu', 'allowed', 'dns'}
                or peer['kind'] not in ('wireguard', 'amneziawg', 'proxy')
                or peer['network'] not in (('tcp','udp','both') if peer['kind']=='proxy' else ('udp',))):
            die('unsupported or invalid connection backend')
        pinned = valid_ip(peer['endpoint'])
        if type(peer['port']) is not int or not 1 <= peer['port'] <= 65535:
            die('invalid transport port')
        conf = Path(peer['config'])
        if peer['kind'] != 'proxy':
            content = conf.read_text(encoding='utf-8')
            # Pin-check actual config. `wg setconf` never runs shell hooks.
            actual = [line.split('=', 1)[1].strip() for line in content.splitlines()
                      if re.match(r'^\s*Endpoint\s*=', line, re.I)]
            if actual != [f'{pinned}:{peer["port"]}']:
                die('WireGuard endpoint is not pinned to manifest')
        if not isinstance(peer['addresses'], list) or not peer['addresses'] or len(peer['addresses']) > 8:
            die('invalid interface addresses')
        for addr in peer['addresses']:
            parsed = ipaddress.ip_interface(addr)
            if parsed.version != 4 or str(parsed) != addr:
                die('invalid interface address')
        if type(peer['mtu']) is not int or not 576 <= peer['mtu'] <= 1500:
            die('invalid MTU')
        if not isinstance(peer['allowed'], list) or not peer['allowed']:
            die('invalid AllowedIPs metadata')
        allowed = [ipaddress.ip_network(x, strict=False) for x in peer['allowed']]
        if any(n.version != 4 for n in allowed) or not allowed:
            die('invalid AllowedIPs')
        # AWG userspace UAPI sockets may share a mount namespace across VPN
        # sessions; a namespace-specific interface name avoids collisions.
        if peer['kind'] == 'proxy':
            proxy_index = Path(peer['config']).stem.split('-')[-1]
            ifaces[role] = f'vrpx{proxy_index}'
            config = contract.strict_json(contract.capture_private_file(conf, int(invoking_uid)))
            validate_proxy_runtime_config(config, peer, ifaces[role])
            captured_proxies[role] = config
        else:
            ifaces[role] = (f'vrag{namespace[5:11]}{i}' if peer['kind'] == 'amneziawg'
                            else f'vrwg{i}')
    if len({(c['endpoint'],c['port']) for c in connections.values()}) != 2:
        die('duplicate transport endpoints')
    address_networks = [[ipaddress.ip_interface(addr).network for addr in peer['addresses']]
                        for peer in connections.values()]
    if any(a.overlaps(b) for a in address_networks[0] for b in address_networks[1]):
        die('overlapping WG interface networks')
    default_peer = connections[plan['default']]
    split_peer = connections[plan['split']]
    if '0.0.0.0/0' not in default_peer['allowed']:
        die('default tunnel must be full tunnel')
    # Independently check the full AllowedIPs union. An aggregated route is
    # valid when multiple peer prefixes collectively cover every address.
    if first_uncovered_route(routes, split_peer['allowed']) is not None:
        die('split route outside peer AllowedIPs')
    for peer in connections.values():
        addr = ipaddress.ip_address(peer['endpoint'])
        if any(addr in route for route in routes):
            die('endpoint captured by split route')
    # Independently validate the complete DNS contract from the untrusted,
    # user-owned manifest. DoH URL, pinned IP, role and suffixes must remain
    # canonical, with no implicit host DNS lookup or fallback.
    try:
        normalized_dns, desired_dns_routes = dns_contract_module().normalize_policy(
            dns, connections, plan['default'], plan['split'], routes, proxy_configs=captured_proxies)
    except (ValueError, TypeError, KeyError) as exc:
        die('unsafe DNS policy: ' + str(exc))
    if normalized_dns != dns:
        die('noncanonical compiled DNS policy')
    dnsmasq_args = dnsmasq_arguments(dnsmasq, dns)
    # Validate parser options BEFORE modifying the namespace, installing
    # forwarding exceptions or starting either VPN. This requires no DNS
    # socket and exposes incompatible dnsmasq builds as a clear error.
    preflight_dnsmasq(dnsmasq_args)
    wan = cmd(ip, '-o', '-4', 'route', 'show', 'default', capture=True)
    match = re.search(r'\bvia\s+(\S+)\s+dev\s+([\w.-]+)', wan)
    if not match:
        die('missing namespace WAN gateway')
    gateway, wan_iface = match.groups()
    valid_ip(gateway)
    if len(wan_iface) > 15:
        die('invalid WAN interface')
    own_link = cmd(ip, '-o', 'link', 'show', 'dev', wan_iface, capture=True)
    match = re.search(r'@if(\d+):', own_link)
    if not match:
        die('missing veth peer')
    peer_index = match.group(1)
    host_links = host(ip, '-o', 'link', 'show', capture=True)
    host_iface = None
    for line in host_links.splitlines():
        if line.startswith(peer_index + ': '):
            host_iface = line.split()[1].split('@')[0].rstrip(':')
            break
    if not host_iface or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', host_iface):
        die('missing host veth')
    if f'link-netns {namespace}' not in host(ip, '-d', '-o', 'link', 'show', 'dev', host_iface, capture=True):
        die('wrong host veth namespace')
    host(nft, '-j', 'list', 'chain', 'inet', 'filter', 'forward', capture=True)
    tag = f'vpn-route:{namespace}'
    created = []
    awg_processes = []
    proxy_processes = []
    dns_process = None
    doh_processes = []
    guard_installed = False

    proxy_readers = []
    ready_file = directory / 'helper-ready'
    marker_command = [os.environ['VPN_ROUTE_SETPRIV'], '--reuid', invoking_uid,
                      '--regid', os.environ['SUDO_GID'], '--clear-groups',
                      '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all',
                      '--no-new-privs']

    def terminate(signum, _frame):
        raise InterruptedError(f'signal {signum}')

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    try:
        # Fail closed BEFORE installing host forwarding permissions.
        script = guard_script(ifaces, connections, wan_iface, plan['split'], routes, desired_dns_routes)
        subprocess.run([nft, '-f', '-'], input=script, text=True, check=True)
        guard_installed = True
        # Install endpoint routes on veth even after the default VPN route changes.
        for peer in connections.values():
            cmd(ip, '-4', 'route', 'replace', f'{peer["endpoint"]}/32', 'via', gateway, 'dev', wan_iface)
        # Host exceptions are confined to each pinned endpoint and transport.
        for rule in host_forward_rules(connections, host_iface, tag):
            host(nft, *rule)
        for role, peer in connections.items():
            if peer['kind'] == 'proxy':
                start_proxy(peer, ifaces[role], wan_iface, ip, singbox, created, proxy_processes, captured=captured_proxies[role], readers=proxy_readers)
            else:
                start_tunnel(peer, ifaces[role], ip, wg, awg, awg_go, created, awg_processes)
        cmd(ip, '-4', 'route', 'replace', 'default', 'dev', ifaces[plan['default']])
        # Corporate destinations override the default VPN; process large
        # route sets in one iproute2 batch instead of thousands of subprocesses.
        apply_split_routes(ip, routes, ifaces[plan['split']])
        # DNS servers can be outside the corporate CIDR list: pin those explicitly.
        # Route every literal DNS transport destination (plain DNS IP or
        # DoH bootstrap IP) through its explicitly assigned VPN interface.
        for server, role in desired_dns_routes.items():
            cmd(ip, '-4', 'route', 'replace', f'{server}/32', 'dev', ifaces[role])
        # Each DoH upstream has its own unprivileged loopback listener.
        # dnsmasq never contacts the DoH bootstrap host directly.
        doh_ports = {}
        for server in dns_upstreams(dns):
            if isinstance(server, dict) and doh_key(server) not in doh_ports:
                process, port = start_doh_forwarder(server)
                doh_processes.append(process)
                doh_ports[doh_key(server)] = port
        dnsmasq_args = dnsmasq_arguments(dnsmasq, dns, doh_ports)
        preflight_dnsmasq(dnsmasq_args)
        dns_process = subprocess.Popen(dnsmasq_args, stdin=subprocess.DEVNULL)
        time.sleep(0.2)
        if dns_process.poll() is not None:
            die('DNS forwarder failed to start')
        # Detect any already-dead required process before advertising readiness.
        assert_backends_alive(proxy_processes, awg_processes)
        if any(process.poll() is not None for process in doh_processes):
            die('DoH forwarder exited unexpectedly')
        subprocess.run(marker_command + [sys.executable, '-I', '-c',
                        'import os,sys; os.umask(0o077); from pathlib import Path; Path(sys.argv[1]).touch(mode=0o600)',
                        str(ready_file)], check=True)
        while True:
            assert_backends_alive(proxy_processes, awg_processes)
            if any(process.poll() is not None for process in doh_processes):
                die('DoH forwarder exited unexpectedly')
            if dns_process.poll() is not None:
                die('DNS forwarder exited unexpectedly')
            ready, _, _ = select.select([sys.stdin.buffer], [], [], 0.5)
            if ready and not sys.stdin.buffer.read(1):
                break
            if ready:  # supervisor wrote stop or closed control FIFO
                break
    finally:
        # A second signal must not interrupt the safety operations.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        cleanup_runtime(marker_command, ready_file, guard_installed, nft, ip, wan_iface,
                        host, tag, created, [dns_process] + list(reversed(doh_processes + proxy_processes + awg_processes)),
                        proxy_readers)


def entrypoint():
    try:
        main()
    except (ValueError, OSError, RuntimeError, subprocess.CalledProcessError, InterruptedError) as exc:
        print('vpn-route composite:', exc, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(entrypoint())
