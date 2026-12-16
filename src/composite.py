"""Composite policy compiler, independent of VPN provider names.

The policy is data-only: no shell hooks or root commands, and only supported
adapter kinds can instantiate a tunnel. A future provider is an adapter, not a
special case in the route policy.
"""
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re

ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')
SUFFIX = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$')
WG_INTERFACE = {'address', 'privatekey', 'listenport', 'fwmark', 'dns', 'mtu'}
WG_PEER = {'publickey', 'presharedkey', 'endpoint', 'allowedips', 'persistentkeepalive'}
WG_DEVICE_INTERFACE = {'privatekey', 'listenport', 'fwmark'}
# Input is bounded for memory/CPU safety. After canonical CIDR collapse there
# may be far fewer actual routes/firewall set elements than input destinations.
MAX_INPUT_DESTINATIONS = 4096
MAX_COMPILED_ROUTES = 4096
MAX_POLICY_BYTES = 1024 * 1024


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
    spec = importlib.util.spec_from_file_location('vpn_route_dns_compiler_contract', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def error(message):
    raise ValueError('Composite profile: ' + message)


def ipv4(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        error('invalid IPv4 address: ' + repr(value))
    if address.version != 4 or address.is_unspecified or address.is_multicast or address.is_loopback or address.is_link_local:
        error('unsupported IPv4 address: ' + repr(value))
    return str(address)


def subnet(value, allow_default=False):
    try:
        return policy_contract_module().subnet(value, allow_default)
    except ValueError as exc:
        error(str(exc))


def first_uncovered_route(destinations, allowed_ips):
    return policy_contract_module().first_uncovered_route(destinations, allowed_ips)


def parse_wg(src, target, resolver):
    """Strictly compile wg-quick syntax to wg setconf; no shell hooks survive."""
    if src.stat().st_size > 1024 * 1024:
        error('WireGuard config exceeds 1MiB')
    blocks = {'interface': {}, 'peer': {}}
    section = None
    seen = set()
    for n, raw in enumerate(src.read_text(encoding='utf-8').splitlines(), 1):
        line = raw.split('#', 1)[0].strip()
        if not line or line.startswith(';'):
            continue
        if line.lower() in ('[interface]', '[peer]'):
            section = line[1:-1].lower()
            if section in seen:
                error('multiple WireGuard sections/peers unsupported')
            seen.add(section)
            continue
        if section is None or '=' not in line:
            error(f'invalid WireGuard line {n}')
        key, value = [s.strip() for s in line.split('=', 1)]
        k = key.lower()
        if k not in (WG_INTERFACE if section == 'interface' else WG_PEER):
            error(f'unsupported WireGuard option {key!r} (hooks are forbidden)')
        if k in blocks[section] or not value:
            error(f'duplicate/empty WireGuard option {key!r}')
        blocks[section][k] = (key, value)
    iface, peer = blocks['interface'], blocks['peer']
    if seen != {'interface', 'peer'} or not {'address', 'privatekey'} <= iface.keys() or not {'publickey', 'endpoint', 'allowedips'} <= peer.keys():
        error('WireGuard requires one [Interface] with Address, PrivateKey and one [Peer]')
    addresses = [str(ipaddress.ip_interface(value.strip())) for value in iface['address'][1].split(',')]
    addresses = [v for v in addresses if ipaddress.ip_interface(v).version == 4]
    if not addresses:
        error('WireGuard requires an IPv4 interface address')
    endpoint = peer['endpoint'][1]
    if endpoint.count(':') != 1:
        error('WireGuard endpoint must be host:port (IPv4 transport)')
    host, port_text = endpoint.rsplit(':', 1)
    if not port_text.isdecimal() or not 1 <= int(port_text) <= 65535:
        error('invalid WireGuard endpoint port')
    endpoint_ip, port = resolver(host), int(port_text)
    allowed = [ipaddress.ip_network(x.strip(), strict=False) for x in peer['allowedips'][1].split(',')]
    allowed = [n for n in allowed if n.version == 4]
    if not allowed:
        error('WireGuard peer has no IPv4 AllowedIPs')
    dns = []
    if 'dns' in iface:
        dns = [ipv4(v.strip()) for v in iface['dns'][1].split(',') if v.strip() and ':' not in v]
    mtu = int(iface.get('mtu', ('', '1420'))[1])
    if not 576 <= mtu <= 1500:
        error('invalid WireGuard MTU')
    lines = ['[Interface]']
    for k, (original, value) in iface.items():
        if k in WG_DEVICE_INTERFACE:
            lines.append(f'{original} = {value}')
    lines.extend(['', '[Peer]'])
    for k, (original, value) in peer.items():
        if k == 'endpoint':
            value = f'{endpoint_ip}:{port}'
        lines.append(f'{original} = {value}')
    target.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    target.chmod(0o600)
    return {'kind': 'wireguard', 'config': str(target), 'endpoint': endpoint_ip,
            'port': port, 'network': 'udp', 'addresses': addresses, 'mtu': mtu,
            'allowed': [str(n) for n in allowed], 'dns': dns}



def _is_legacy_policy(connections, routing):
    """Preserve the exact two-VPN executable manifest and digest contract."""
    if len(connections) != 2 or not isinstance(routing, dict):
        return False
    default, rules = routing.get('default'), routing.get('rules')
    if not isinstance(default, str) or default not in connections or not isinstance(rules, list) or len(rules) != 1:
        return False
    rule = rules[0]
    return (isinstance(rule, dict) and set(rule) == {'via', 'destinations'}
            and rule['via'] in connections and rule['via'] != default
            and isinstance(rule['destinations'], list)
            and bool(rule['destinations']))


def _compile_general_policy(obj, lookup, workdir, resolver, adapters):
    """Compile data only; the privileged helper must validate it again.

    New v2 runtime manifests are deliberately distinct from the existing
    v1 two-backend manifest, with explicit policy and resource indices.
    No native networking occurs in the compiler.
    """
    contract = policy_contract_module()
    connections = obj['connections']
    try:
        normalized = contract.normalize_routing(connections, obj['routing'])
    except ValueError as exc:
        error(str(exc))
    compilers = {'wireguard': parse_wg}
    compilers.update(adapters or {})
    compiled = {}
    proxies = {}
    for index, (role, profile) in enumerate(connections.items()):
        if not isinstance(profile, str) or not profile or profile not in lookup:
            error('missing referenced profile for role ' + role)
        kind, path = lookup[profile]
        if kind not in compilers:
            error('unsupported composite backend for role ' + role)
        output = workdir / (f'px-{index}.json' if kind == 'proxy' else f'wg-{index}.conf')
        peer = compilers[kind](path, output, resolver)
        peer['index'] = index
        compiled[role] = peer
        if kind == 'proxy':
            proxies[role] = json.loads(output.read_text(encoding='utf-8'))
    if len({(peer['endpoint'], peer['port'], peer['network'])
            for peer in compiled.values()}) != len(compiled):
        error('duplicate VPN transport endpoint')
    connected = []
    for role, peer in compiled.items():
        for address in peer['addresses']:
            network = ipaddress.ip_interface(address).network
            if any(network.overlaps(other) for other in connected):
                error('overlapping composite interface networks')
            connected.append(network)
    if '0.0.0.0/0' not in compiled[normalized['default']]['allowed']:
        error('default tunnel must have full IPv4 AllowedIPs')
    protected = {peer['endpoint'] for peer in compiled.values()}
    for role, cidrs in normalized['static_routes'].items():
        if role != contract.HOST:
            uncovered = first_uncovered_route(cidrs, compiled[role]['allowed'])
            if uncovered is not None:
                error('destination outside ' + role + ' AllowedIPs: ' + str(uncovered))
        for cidr in cidrs:
            network = ipaddress.ip_network(cidr)
            if any(ipaddress.ip_address(endpoint) in network for endpoint in protected):
                error('VPN endpoint overlaps explicit route')
            if any(network.overlaps(other) for other in connected):
                error('static destination overlaps tunnel connected network')
    # A domain suffix can discover arbitrary public addresses; partial peer
    # AllowedIPs cannot guarantee coverage without a separate approval list.
    for role, suffixes in normalized['domain_routes'].items():
        if role != contract.HOST and suffixes and '0.0.0.0/0' not in compiled[role]['allowed']:
            error('dynamic domain requires full IPv4 AllowedIPs for ' + role)
    try:
        dns, paths = dns_contract_module().normalize_policy(
            obj['dns'], compiled, normalized['default'], proxy_configs=proxies)
    except (ValueError, KeyError, TypeError) as exc:
        error(str(exc))
    for address, dns_role in paths.items():
        for static_role, routes in normalized['static_routes'].items():
            if static_role != dns_role and any(
                    ipaddress.ip_address(address) in ipaddress.ip_network(route)
                    for route in routes):
                error('DNS pin conflicts with explicit destination route')
    manifest = {
        'version': 2, 'default': normalized['default'],
        'routing': normalized, 'connections': compiled, 'dns': dns,
    }
    encoded = json.dumps(manifest, sort_keys=True, ensure_ascii=True) + '\n'
    if len(encoded.encode('utf-8')) > MAX_POLICY_BYTES:
        error('compiled manifest exceeds 1 MiB')
    target = workdir / 'composite.json'
    target.write_text(encoded, encoding='utf-8')
    target.chmod(0o600)
    return target, manifest


def compile_policy(policy_file, lookup, workdir, resolver, *, adapters=None):
    """Compile a composite profile into a fully pinned, minimal runtime plan.

    WG, AWG and sing-box TUN adapters implement IPv4 routes. Unknown kinds fail closed.
    The schema does not depend on provider names or any profile filename.
    """
    if policy_file.stat().st_size > MAX_POLICY_BYTES:
        error('policy too large')
    obj = json.loads(policy_file.read_text(encoding='utf-8'))
    if not isinstance(obj, dict) or set(obj) != {'version', 'connections', 'routing', 'dns'} or obj['version'] != 1:
        error('expected version=1, connections, routing, dns')
    connections = obj['connections']
    if (not isinstance(connections, dict) or not 1 <= len(connections) <= 4096
            or any(not isinstance(k, str) or not ID.fullmatch(k)
                   or not isinstance(v, str) or not v for k, v in connections.items())):
        error('invalid composite connection references')
    routing_input = obj['routing']
    if (not isinstance(routing_input, dict) or set(routing_input) != {'default', 'rules'}
            or not isinstance(routing_input['default'], str)
            or not isinstance(routing_input['rules'], list)):
        error('invalid routing policy')
    if len(connections) == 2 and not routing_input['rules']:
        # A two-role legacy profile with an empty split was previously
        # rejected. Keep that contract; one-role generalized default-only
        # profiles are a separate case.
        error('two-VPN legacy profile requires a split rule')
    if not _is_legacy_policy(connections, routing_input):
        return _compile_general_policy(obj, lookup, workdir, resolver, adapters)
    routing = obj['routing']
    if not isinstance(routing, dict) or set(routing) != {'default', 'rules'}:
        error('routing requires default and rules')
    default = routing['default']
    if (not isinstance(default, str) or default not in connections
            or not isinstance(routing['rules'], list) or not routing['rules']):
        error('default connection and at least one explicit split rule required')
    other = next(k for k in connections if k != default)
    if len(routing['rules']) != 1 or not isinstance(routing['rules'][0], dict) or set(routing['rules'][0]) != {'via', 'destinations'} or routing['rules'][0]['via'] != other:
        error('one split rule for the non-default connection required')
    cidrs = routing['rules'][0]['destinations']
    if (not isinstance(cidrs, list) or not cidrs or len(cidrs) > MAX_INPUT_DESTINATIONS
            or any(not isinstance(c, str) for c in cidrs)):
        error('invalid destination list')
    # Shared pure policy contract; the executable schema stays legacy.
    try:
        normalized = policy_contract_module().normalize_routing(connections, routing)
    except ValueError as exc:
        error(str(exc))
    cidrs = normalized['static_routes'][other]
    compilers = {'wireguard': parse_wg}
    compilers.update(adapters or {})
    manifest_connections = {}
    proxy_configs = {}
    for index, (label, profile) in enumerate(connections.items()):
        if profile not in lookup:
            error('missing referenced profile: ' + profile)
        kind, path = lookup[profile]
        if kind not in compilers:
            error(f'{kind} is not yet supported in composite routing (needs separate adapter); profile {profile}')
        target = workdir / (f'px-{index}.json' if kind == 'proxy' else f'wg-{index}.conf')
        manifest_connections[label] = compilers[kind](path, target, resolver)
        if kind == 'proxy':
            proxy_configs[label] = json.loads(target.read_text(encoding='utf-8'))
    if len({(c['endpoint'], c['port']) for c in manifest_connections.values()}) != 2:
        error('connections must have different endpoints')
    # No policy route can capture an endpoint; these must stay on the veth.
    for conn in manifest_connections.values():
        addr = ipaddress.ip_address(conn['endpoint'])
        if any(addr in ipaddress.ip_network(c) for c in cidrs):
            error('VPN endpoint overlaps a split destination')
    if ipaddress.ip_network('0.0.0.0/0') not in [ipaddress.ip_network(n) for n in manifest_connections[default]['allowed']]:
        error('default connection must have AllowedIPs=0.0.0.0/0')
    # Destinations are collapsed, but the peer may express the same coverage
    # using several adjacent AllowedIPs entries. Validate the complete union.
    uncovered = first_uncovered_route(cidrs, manifest_connections[other]['allowed'])
    if uncovered is not None:
        error('split destination not covered by peer AllowedIPs: ' + str(uncovered))
    try:
        dns, dns_paths = dns_contract_module().normalize_policy(
            obj['dns'], manifest_connections, default, other, cidrs, proxy_configs=proxy_configs)
    except ValueError as exc:
        error(str(exc))
    # Make DNS route selection explicit and unambiguous.
    # Distinct WG interfaces must not install overlapping connected routes.
    networks = [[ipaddress.ip_interface(a).network for a in c['addresses']]
                for c in manifest_connections.values()]
    if any(a.overlaps(b) for a in networks[0] for b in networks[1]):
        error('overlapping WireGuard interface networks')
    manifest = {'version': 1, 'default': default, 'split': other, 'routes': cidrs,
                'connections': manifest_connections,
                'dns': dns}
    target = workdir / 'composite.json'
    encoded = json.dumps(manifest, sort_keys=True) + '\n'
    if len(encoded.encode('utf-8')) > MAX_POLICY_BYTES:
        error('compiled manifest exceeds 1 MiB')
    target.write_text(encoded, encoding='utf-8')
    target.chmod(0o600)
    return target, manifest
