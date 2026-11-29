"""Validated, provider-neutral sing-box outbound contract for composite TUN.

This module is read from an immutable Nix store path by both the unprivileged
compiler and the privileged runtime. It never executes profile-provided hooks,
external plugins, routes, or arbitrary sing-box inbounds.
"""
import copy
import ipaddress

PROTOCOLS = {'vmess', 'vless', 'trojan', 'shadowsocks'}
# Only transport/authentication options are allowed to vary with the profile.
# Never accept dial overrides, external plugins, custom file paths or routing.
COMMON = {'type', 'server', 'server_port', 'tag', 'tls', 'transport', 'network',
          'multiplex', 'udp_over_tcp'}
FIELDS = {
    'vmess': {'uuid', 'security', 'alter_id', 'global_padding', 'authenticated_length'},
    'vless': {'uuid', 'flow', 'packet_encoding'},
    'trojan': {'password'},
    'shadowsocks': {'password', 'method'},
}
TLS_FIELDS = {'enabled', 'server_name', 'insecure', 'alpn', 'utls', 'reality'}
TRANSPORT_FIELDS = {'type', 'path', 'headers', 'host', 'service_name', 'method',
                    'max_early_data', 'early_data_header_name', 'idle_timeout', 'ping_timeout'}


def validate_outbound(outbound):
    if not isinstance(outbound, dict) or outbound.get('type') not in PROTOCOLS:
        raise ValueError('unsupported proxy protocol')
    kind = outbound['type']
    extras = set(outbound) - COMMON - FIELDS[kind]
    if extras:
        raise ValueError('unsupported proxy option(s): ' + ', '.join(sorted(map(str, extras))))
    for field in ('server', 'tag'):
        if not isinstance(outbound.get(field), str) or not outbound[field]:
            raise ValueError('invalid proxy ' + field)
    ip = ipaddress.ip_address(outbound['server'])
    if ip.version != 4 or str(ip) != outbound['server'] or ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        raise ValueError('proxy endpoint must be pinned to a public IPv4 address')
    port = outbound.get('server_port')
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('invalid proxy endpoint port')
    if outbound['tag'] != 'tunnel':
        raise ValueError('proxy outbound tag must be tunnel')
    if kind in ('vless', 'vmess') and not isinstance(outbound.get('uuid'), str):
        raise ValueError('proxy UUID missing')
    if kind in ('trojan', 'shadowsocks') and not isinstance(outbound.get('password'), str):
        raise ValueError('proxy password missing')
    if kind == 'shadowsocks' and not isinstance(outbound.get('method'), str):
        raise ValueError('proxy encryption method missing')
    tls = outbound.get('tls')
    if tls is not None:
        if not isinstance(tls, dict) or set(tls) - TLS_FIELDS:
            raise ValueError('unsupported proxy option: tls')
        if type(tls.get('enabled')) is not bool:
            raise ValueError('invalid proxy tls.enabled')
        if 'server_name' in tls and not isinstance(tls['server_name'], str):
            raise ValueError('invalid proxy tls.server_name')
        if 'utls' in tls and (not isinstance(tls['utls'], dict)
                             or set(tls['utls']) - {'enabled', 'fingerprint'}):
            raise ValueError('unsupported proxy option: tls.utls')
        if 'reality' in tls and (not isinstance(tls['reality'], dict)
                                or set(tls['reality']) - {'enabled', 'public_key', 'short_id'}):
            raise ValueError('unsupported proxy option: tls.reality')
        if 'alpn' in tls and (not isinstance(tls['alpn'], list)
                               or any(not isinstance(x, str) for x in tls['alpn'])):
            raise ValueError('invalid proxy tls.alpn')
    transport = outbound.get('transport')
    if transport is not None:
        if not isinstance(transport, dict) or set(transport) - TRANSPORT_FIELDS:
            raise ValueError('unsupported proxy option: transport')
        if transport.get('type') not in ('ws', 'http', 'grpc', 'httpupgrade'):
            raise ValueError('unsupported proxy transport')
        if 'headers' in transport and (not isinstance(transport['headers'], dict)
                                      or any(not isinstance(k, str) or not isinstance(v, str)
                                             for k,v in transport['headers'].items())):
            raise ValueError('invalid transport headers')
    # Never pass a nested external process or filesystem-reference field
    # through to a privileged sing-box process.
    def check_tree(value, depth=0):
        if depth > 8:
            raise ValueError('proxy options too deeply nested')
        if isinstance(value, dict):
            for k, v in value.items():
                if not isinstance(k, str) or k.lower() in ('plugin', 'plugin_opts', 'exec', 'command', 'script', 'path_file', 'certificate_path', 'key_path', 'netns', 'detour', 'bind_interface', 'routing_mark'):
                    raise ValueError('unsupported proxy option: ' + str(k))
                check_tree(v, depth+1)
        elif isinstance(value, list):
            if len(value) > 100:
                raise ValueError('proxy option list too long')
            for item in value:
                check_tree(item, depth+1)
        elif value is not None and not isinstance(value, (str, bool, int, float)):
            raise ValueError('invalid proxy option value')
    check_tree(outbound)
    return True


def prepare_outbound(original, resolver):
    if not isinstance(original, dict):
        raise ValueError('proxy profile must be a JSON object')
    obj = copy.deepcopy(original)
    metadata = obj.pop('_vpn_route', {})
    if not isinstance(metadata, dict) or set(metadata) - {'endpoint_network'}:
        raise ValueError('invalid _vpn_route metadata')
    kind = obj.get('type')
    network = metadata.get('endpoint_network', 'both' if kind == 'shadowsocks' else 'tcp')
    if network not in ('tcp', 'udp', 'both'):
        raise ValueError('invalid proxy endpoint_network')
    host = obj.get('server')
    if not isinstance(host, str) or not host:
        raise ValueError('proxy server must be a hostname or IPv4 address')
    ip = resolver(host)
    # Pin the transport IP without changing the original TLS/HTTP authority.
    # sing-box otherwise derives TLS SNI and WebSocket Host from `server`;
    # replacing a hostname with an IPv4 would silently break such profiles.
    try:
        ipaddress.ip_address(host)
        hostname = False
    except ValueError:
        hostname = True
    if hostname:
        tls = obj.get('tls')
        if isinstance(tls, dict) and tls.get('enabled') is True and 'server_name' not in tls:
            tls['server_name'] = host
        transport = obj.get('transport')
        if isinstance(transport, dict):
            kind_transport = transport.get('type')
            headers = transport.get('headers', {})
            has_host_header = (isinstance(headers, dict) and any(
                isinstance(k, str) and k.lower() == 'host' for k in headers))
            if kind_transport == 'ws' and not has_host_header:
                transport.setdefault('headers', {})['Host'] = host
            elif kind_transport == 'httpupgrade' and not has_host_header and 'host' not in transport:
                transport['host'] = host
            elif kind_transport == 'http' and not has_host_header and 'host' not in transport:
                transport['host'] = [host]
    obj['server'] = ip
    obj['tag'] = 'tunnel'
    validate_outbound(obj)
    return obj, ip, obj['server_port'], network


def tunnel_config(outbound, index):
    if index not in (0, 1):
        raise ValueError('invalid composite proxy index')
    address = f'198.18.0.{1 + index * 4}/30'
    iface = f'vrpx{index}'
    config = {
        'log': {'level': 'warn', 'timestamp': True},
        'inbounds': [{'type': 'tun', 'tag': 'tun-in', 'interface_name': iface,
                      'address': [address], 'mtu': 1500, 'stack': 'system',
                      'auto_route': False, 'auto_redirect': False, 'strict_route': False}],
        'outbounds': [outbound],
        'route': {'final': 'tunnel'},
    }
    return config, iface, address
