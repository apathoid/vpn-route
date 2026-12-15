"""Validated, provider-neutral sing-box outbound contract for composite TUN.

This module is read from an immutable Nix store path by both the unprivileged
compiler and the privileged runtime. It never executes profile-provided hooks,
external plugins, routes, or arbitrary sing-box inbounds.
"""
import copy
import ipaddress
import json
import math
import re
import os
import stat

PROTOCOLS = {'vmess', 'vless', 'trojan', 'shadowsocks'}
# Only transport/authentication options are allowed to vary with the profile.
# Never accept dial overrides, external plugins, custom file paths or routing.
COMMON = {'type', 'server', 'server_port', 'tag', 'network', 'multiplex'}
STREAM = {'tls', 'transport'}
FIELDS = {
    'vmess': STREAM | {'uuid', 'security', 'alter_id', 'global_padding', 'authenticated_length', 'packet_encoding'},
    'vless': STREAM | {'uuid', 'flow', 'packet_encoding'},
    'trojan': STREAM | {'password'},
    'shadowsocks': {'password', 'method', 'udp_over_tcp', 'plugin', 'plugin_opts'},
}
TLS_FIELDS = {'enabled', 'server_name', 'insecure', 'alpn', 'utls', 'reality',
              'disable_sni', 'min_version', 'max_version', 'cipher_suites',
              'curve_preferences', 'certificate', 'certificate_public_key_sha256',
              'client_certificate', 'client_key', 'fragment', 'fragment_fallback_delay',
              'record_fragment', 'handshake_timeout', 'engine'}
TRANSPORT_FIELDS = {
    'ws': {'path', 'headers', 'max_early_data', 'early_data_header_name'},
    'http': {'host', 'path', 'method', 'headers', 'idle_timeout', 'ping_timeout'},
    'grpc': {'service_name', 'idle_timeout', 'ping_timeout', 'permit_without_stream'},
    'httpupgrade': {'host', 'path', 'headers'},
    'quic': set(),
}


class PluginOptionError(ValueError):
    """Fixed safe validation reason, never an exception from native code."""


class UnsupportedPlugin(ValueError):
    """Recognized capability outside the admitted native subset."""

    def __init__(self, reason, *, credentials=()):
        super().__init__(reason)
        self.credentials = credentials


def plugin_options(plugin, raw, *, sip002=False):
    """Canonical subset of sing-box v1.14.4 SIP003 parser.

    No escaping: rejecting backslashes and embedded equals avoids a parser
    differential. Native defaults: websocket, path '/', host cloudfront.com
    (HTTP only), mux=1. Native manual TLS without host cannot preserve both
    authorities across pinning and is rejected. SIP002 source normalization
    instead uses the original v2ray-plugin's shared HTTP/TLS host default.
    sip002 is internal to conversion; root/manual validation never enables it.
    """
    if not isinstance(plugin, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', plugin):
        raise PluginOptionError('invalid plugin name')
    if not isinstance(raw, str) or len(raw.encode('utf-8')) > 4096 or '\\' in raw or any(
            ord(c) < 32 or ord(c) == 127 for c in raw):
        raise PluginOptionError('invalid plugin options')
    options = {}
    if raw:
        # SIP003 accepts exactly one trailing separator; never hide empty keys.
        if raw.endswith(';'):
            raw = raw[:-1]
        for part in raw.split(';'):
            key, eq, value = part.partition('=')
            if (not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,63}', key)
                    or key in options or '=' in value
                    or (eq and not value and not (sip002 and key in ('loglevel','password')))):
                raise PluginOptionError('invalid plugin options')
            options[key] = value if eq else None
            if len(options) > 16:
                raise PluginOptionError('invalid plugin options')
    # Explicitly forbidden even for a recognized unsupported plugin.
    if any(k.lower() in {'server','cert','certraw','key','certpath','keypath',
                         'allowinsecure','insecure','skip-cert-verify','skip_cert_verify',
                         'bind','bind_interface','detour','remote','remotehost','remoteport',
                         'local','localhost','localport','localaddr','remoteaddr','fwmark',
                         'exec','command','script','config'}
           for k in options):
        raise PluginOptionError('forbidden plugin options')
    if plugin not in ('v2ray-plugin', 'obfs-local', 'simple-obfs'):
        raise PluginOptionError('unsupported proxy option: plugin')
    if plugin != 'v2ray-plugin':
        # Only recognize documented simple-obfs options, not arbitrary keys.
        if set(options) - {'obfs', 'obfs-host'} or options.get('obfs', 'http') not in ('http','tls'):
            raise PluginOptionError('invalid plugin options')
        if 'obfs-host' in options and not isinstance(options['obfs-host'], str):
            raise PluginOptionError('invalid plugin options')
        raise UnsupportedPlugin('unsupported plugin')
    source_only = {'fastOpen', 'loglevel', 'disableAccessLog', 'password'} if sip002 else set()
    if set(options) - ({'mode', 'tls', 'host', 'path', 'mux', 'fast-open'} | source_only):
        raise PluginOptionError('unrecognized plugin options')
    if 'tls' in options and options['tls'] is not None:
        raise PluginOptionError('invalid plugin TLS flag')
    mode = options.get('mode', 'websocket')
    if mode not in ('websocket', 'quic', 'hysteria2'):
        raise PluginOptionError('invalid plugin mode')
    host = options.get('host', 'cloudfront.com')
    path = options.get('path', '/')
    mux = options.get('mux', '1')
    if (not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9.-]{1,253}', host)
            or not isinstance(path, str) or not path.startswith('/')
            or any(c.isspace() for c in path) or '#' in path
            or re.search(r'%(?![0-9a-fA-F]{2})', path)
            or not isinstance(mux, str) or not re.fullmatch(r'[0-9]{1,9}', mux)):
        raise PluginOptionError('invalid plugin options')
    if 'fast-open' in options and options['fast-open'] not in (None, 'true', 'false'):
        raise PluginOptionError('invalid plugin fast-open flag')
    # The original SIP003 adapter treats fastOpen/disableAccessLog by
    # presence, not by parsing a Go CLI boolean. Do not silently drop them.
    for flag in ('fastOpen', 'disableAccessLog'):
        if flag in options and options[flag] not in (None, 'true', 'false', '1', '0'):
            raise PluginOptionError('invalid plugin flag')
    if 'loglevel' in options and (not isinstance(options['loglevel'], str)
            or options['loglevel'].lower() not in ('','debug','info','warning','error','none')):
        raise PluginOptionError('invalid plugin loglevel')
    credentials = ()
    if 'password' in options:
        if mode != 'hysteria2' or not isinstance(options['password'], str):
            raise PluginOptionError('invalid plugin transport password')
        credentials = (options['password'],)
    if mode != 'websocket':
        raise UnsupportedPlugin('unsupported plugin transport', credentials=credentials)
    if {'fast-open','fastOpen','loglevel','disableAccessLog'} & options.keys():
        raise UnsupportedPlugin('unsupported plugin options')
    if int(mux) > 1:
        raise UnsupportedPlugin('unsupported plugin mux count')
    if 'tls' in options and 'host' not in options and not sip002:
        raise UnsupportedPlugin('plugin TLS requires explicit host')
    # Native mux > 0 is only a wrapper. External mux counts >1 are not
    # equivalent to the requested connection count, so do not import them.
    return ';'.join(['mode=websocket'] + (['tls'] if 'tls' in options else []) +
                    ['host='+host, 'path='+path, 'mux='+('1' if int(mux) else '0')])


def validate_plugin(outbound):
    if 'plugin' not in outbound:
        if 'plugin_opts' in outbound:
            raise ValueError('plugin options require plugin')
        return
    if outbound['type'] != 'shadowsocks':
        raise ValueError('unsupported proxy option: plugin')
    try:
        plugin_options(outbound['plugin'], outbound.get('plugin_opts', ''))
    except UnsupportedPlugin:
        raise ValueError('unsupported proxy option: plugin capability') from None
    if outbound.get('network') not in ('tcp', ['tcp']):
        raise ValueError('plugin requires TCP-only network')
    if 'udp_over_tcp' in outbound or 'multiplex' in outbound:
        raise ValueError('unsupported plugin UDP/multiplex combination')


def validate_outbound(outbound):
    if (not isinstance(outbound, dict) or not isinstance(outbound.get('type'), str)
            or outbound['type'] not in PROTOCOLS):
        raise ValueError('unsupported proxy protocol')
    kind = outbound['type']
    extras = set(outbound) - COMMON - FIELDS[kind]
    if extras:
        raise ValueError('unsupported proxy option')
    for field in ('server', 'tag'):
        if not isinstance(outbound.get(field), str) or not outbound[field]:
            raise ValueError('invalid proxy ' + field)
    ip = ipaddress.ip_address(outbound['server'])
    if ip.version != 4 or str(ip) != outbound['server'] or ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local:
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
    def string_list(value):
        return isinstance(value, str) or (isinstance(value, list) and
                                           all(isinstance(x, str) for x in value))

    for field in ('tls', 'transport', 'multiplex', 'udp_over_tcp'):
        if field in outbound and outbound[field] is None:
            raise ValueError('null proxy option')
    tls = outbound.get('tls')
    if tls is not None:
        if not isinstance(tls, dict) or set(tls) - TLS_FIELDS:
            raise ValueError('unsupported proxy option: tls')
        if 'enabled' in tls and type(tls['enabled']) is not bool:
            raise ValueError('invalid proxy tls.enabled')
        if 'server_name' in tls and not isinstance(tls['server_name'], str):
            raise ValueError('invalid proxy tls.server_name')
        if 'utls' in tls and (not isinstance(tls['utls'], dict)
                             or set(tls['utls']) - {'enabled', 'fingerprint'}):
            raise ValueError('unsupported proxy option: tls.utls')
        if 'reality' in tls and (not isinstance(tls['reality'], dict)
                                or set(tls['reality']) - {'enabled', 'public_key', 'short_id'}):
            raise ValueError('unsupported proxy option: tls.reality')
        if 'alpn' in tls and not string_list(tls['alpn']):
            raise ValueError('invalid proxy tls.alpn')
    transport = outbound.get('transport')
    if transport is not None:
        if not isinstance(transport, dict):
            raise ValueError('unsupported proxy option: transport')
        if not isinstance(transport.get('type'), str) or transport['type'] not in TRANSPORT_FIELDS:
            raise ValueError('unsupported proxy transport')
        if set(transport) - {'type'} - TRANSPORT_FIELDS[transport['type']]:
            raise ValueError('unsupported proxy option: transport')
        if 'headers' in transport and (not isinstance(transport['headers'], dict)
                                      or any(not isinstance(k, str) or not string_list(v)
                                             for k,v in transport['headers'].items())):
            raise ValueError('invalid transport headers')
    # Explicit recursive schemas: no arbitrary nested native objects cross the root boundary.
    def scalar(obj, fields):
        if not isinstance(obj, dict) or set(obj) - set(fields):
            raise ValueError('unsupported nested proxy option')
        for k, v in obj.items():
            if type(v) not in fields[k]:
                raise ValueError('invalid nested proxy option type')
    for key in ('uuid', 'password', 'method'):
        if key in outbound and (not isinstance(outbound[key], str) or not outbound[key]):
            raise ValueError('invalid proxy option type')
    for key in ('security', 'flow', 'packet_encoding'):
        if key in outbound and not isinstance(outbound[key], str):
            raise ValueError('invalid proxy option type')
    if 'packet_encoding' in outbound and outbound['packet_encoding'] not in ('', 'packetaddr', 'xudp'):
        raise ValueError('invalid packet encoding')
    if 'flow' in outbound and outbound['flow'] not in ('', 'xtls-rprx-vision'):
        raise ValueError('invalid flow')
    for key in ('global_padding', 'authenticated_length'):
        if key in outbound and type(outbound[key]) is not bool:
            raise ValueError('invalid proxy boolean')
    if 'alter_id' in outbound and (type(outbound['alter_id']) is not int or outbound['alter_id'] < 0):
        raise ValueError('invalid alter_id')
    if 'network' in outbound:
        value = outbound['network']
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list) or not all(x in ('tcp', 'udp') for x in value):
            raise ValueError('invalid proxy network')
    if 'multiplex' in outbound:
        m = outbound['multiplex']
        scalar(m, {'enabled': (bool,), 'protocol': (str,), 'max_connections': (int,),
                   'min_streams': (int,), 'max_streams': (int,), 'padding': (bool,), 'brutal': (dict,)})
        if 'brutal' in m:
            scalar(m['brutal'], {'enabled': (bool,), 'up_mbps': (int,), 'down_mbps': (int,)})
    if 'udp_over_tcp' in outbound and type(outbound['udp_over_tcp']) is not bool:
        scalar(outbound['udp_over_tcp'], {'enabled': (bool,), 'version': (int,)})
    if tls is not None:
        listable = ('alpn', 'cipher_suites', 'curve_preferences', 'certificate',
                    'certificate_public_key_sha256', 'client_certificate', 'client_key')
        scalar(tls, {k: (str, list) for k in listable} |
               {k: (bool,) for k in ('enabled', 'insecure', 'disable_sni', 'fragment', 'record_fragment')} |
               {k: (str,) for k in ('server_name', 'min_version', 'max_version', 'engine',
                                      'fragment_fallback_delay', 'handshake_timeout')} |
               {'utls': (dict,), 'reality': (dict,)})
        if any(not string_list(tls[k]) for k in listable if k in tls):
            raise ValueError('invalid TLS list')
        if tls.get('engine', '') not in ('', 'go'):
            raise ValueError('unsupported TLS engine')
        if 'utls' in tls:
            scalar(tls['utls'], {'enabled': (bool,), 'fingerprint': (str,)})
        if 'reality' in tls:
            scalar(tls['reality'], {'enabled': (bool,), 'public_key': (str,), 'short_id': (str,)})
    if transport is not None:
        scalar(transport, {k: (str,) for k in TRANSPORT_FIELDS[transport['type']] | {'type'}
                           if k not in ('headers', 'host', 'max_early_data', 'permit_without_stream')} |
               {'headers': (dict,), 'host': (str, list), 'max_early_data': (int,), 'permit_without_stream': (bool,)})
        if 'host' in transport and (not string_list(transport['host']) or
                (transport['type'] == 'httpupgrade' and not isinstance(transport['host'], str))):
            raise ValueError('invalid transport host')
        if 'max_early_data' in transport and not 0 <= transport['max_early_data'] <= 2**32-1:
            raise ValueError('invalid transport early data')
    validate_plugin(outbound)
    # Never pass a nested external process or filesystem-reference field
    # through to a privileged sing-box process.
    def check_tree(value, depth=0):
        if depth > 8:
            raise ValueError('proxy options too deeply nested')
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError('invalid proxy numeric value')
        if isinstance(value, dict):
            for k, v in value.items():
                if depth == 0 and k in ('plugin', 'plugin_opts'):
                    continue  # independently validated above, strings only
                if not isinstance(k, str) or k.lower() in ('plugin', 'plugin_opts', 'exec', 'command', 'script', 'path_file', 'certificate_path', 'key_path', 'netns', 'detour', 'bind_interface', 'routing_mark'):
                    raise ValueError('unsupported proxy option')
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
    try:
        obj = copy.deepcopy(original)
    except RecursionError:
        # Deeply nested user JSON may exceed the copy recursion limit before
        # reaching the existing explicit field/depth validator.
        raise ValueError('proxy options too deeply nested') from None
    metadata = obj.pop('_vpn_route', {})
    if not isinstance(metadata, dict) or set(metadata) - {'endpoint_network'}:
        raise ValueError('invalid _vpn_route metadata')
    kind = obj.get('type')
    transport = obj.get('transport')
    if kind == 'shadowsocks' and 'plugin' in obj:
        # Keep the native authority independent of the pinned dial address.
        obj['plugin_opts'] = plugin_options(obj['plugin'], obj.get('plugin_opts', ''))
        obj.setdefault('network', 'tcp')
    default_network = ('tcp' if kind == 'shadowsocks' and 'plugin' in obj else
                       'both' if kind == 'shadowsocks' else
                       'udp' if isinstance(transport, dict) and transport.get('type') == 'quic' else 'tcp')
    network = metadata.get('endpoint_network', default_network)
    if network not in ('tcp', 'udp', 'both'):
        raise ValueError('invalid proxy endpoint_network')
    host = obj.get('server')
    if not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,253}', host):
        raise ValueError('proxy server must be a hostname or IPv4 address')
    try:
        source_ip = ipaddress.ip_address(host)
    except ValueError:
        source_ip = None
    if source_ip is not None and (source_ip.version != 4 or source_ip.is_loopback or
                                  source_ip.is_unspecified or source_ip.is_multicast or source_ip.is_link_local):
        raise ValueError('invalid proxy source endpoint')
    try:
        ip = resolver(host)
    except (ValueError, OSError):
        raise ValueError('proxy endpoint resolution failed') from None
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
        if isinstance(tls, dict) and tls.get('enabled') is True and tls.get('server_name', '') == '':
            tls['server_name'] = host
        transport = obj.get('transport')
        if isinstance(transport, dict):
            kind_transport = transport.get('type')
            headers = transport.get('headers', {})
            if not isinstance(headers, dict):
                raise ValueError('invalid transport headers')
            has_host_header = any(isinstance(k, str) and k.lower() == 'host' for k in headers)
            if kind_transport == 'ws' and not has_host_header:
                transport.setdefault('headers', {})['Host'] = host
            elif kind_transport == 'httpupgrade' and not has_host_header and 'host' not in transport:
                transport['host'] = host
            elif kind_transport == 'http' and not has_host_header and 'host' not in transport:
                transport['host'] = [host]
    obj['server'] = ip
    obj['tag'] = 'tunnel'
    validate_outbound(obj)
    validate_endpoint_network(obj, network)
    return obj, ip, obj['server_port'], network


# Retain the existing benchmark-address pool and first two allocations.
# The pool bounds address allocation, not admitted composite tunnel count.
COMPOSITE_TUN_POOL = ipaddress.IPv4Network('198.18.0.0/15')


def tunnel_config(outbound, index):
    if (type(index) is not int
            or not 0 <= index < COMPOSITE_TUN_POOL.num_addresses // 4):
        raise ValueError('invalid composite proxy index')
    address = str(COMPOSITE_TUN_POOL.network_address + 1 + index * 4) + '/30'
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


def standalone_config(outbound, log_level='warn'):
    if log_level not in ('trace', 'debug', 'info', 'warn', 'error', 'fatal', 'panic'):
        raise ValueError('invalid proxy log level')
    # The private readiness scanner needs the native INFO startup event.
    # Higher thresholds cannot suppress it; no raw output is exposed.
    if log_level not in ('trace', 'debug', 'info'):
        log_level = 'info'
    return {
        'log': {'level': log_level, 'timestamp': True},
        'dns': {'servers': [{'tag': 'remote-dns', 'type': 'https', 'server': '1.1.1.1',
                             'server_port': 443, 'tls': {'enabled': True, 'server_name': 'cloudflare-dns.com'},
                             'detour': 'tunnel'}], 'final': 'remote-dns', 'strategy': 'ipv4_only'},
        'inbounds': [{'type': 'tun', 'tag': 'tun-in', 'interface_name': 'tun0', 'address': ['172.19.0.1/30'],
                      'auto_route': True, 'auto_redirect': True, 'strict_route': True, 'stack': 'system'}],
        'outbounds': [outbound],
        'route': {'auto_detect_interface': True, 'rules': [{'protocol': 'dns', 'action': 'hijack-dns'}], 'final': 'tunnel'},
    }


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False).encode('utf-8')


def strict_json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate JSON key')
            result[key] = value
        return result
    def constant(_):
        raise ValueError('invalid JSON constant')
    def finite(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError('invalid JSON number')
        return number
    return json.loads(data, object_pairs_hook=pairs, parse_constant=constant, parse_float=finite)


def validate_endpoint_network(outbound, network):
    # Native QUIC dials UDP; other admitted V2Ray transports dial TCP.
    # Shadowsocks may use TCP and/or UDP; keep its explicit narrowing option.
    if outbound['type'] == 'shadowsocks':
        allowed = ('tcp',) if 'plugin' in outbound else ('tcp', 'udp', 'both')
    elif outbound.get('transport', {}).get('type') == 'quic':
        allowed = ('udp',)
    else:
        allowed = ('tcp',)
    if network not in allowed:
        raise ValueError('unsupported endpoint transport')


def validate_standalone_config(config, ip, port, network='tcp'):
    if not isinstance(config, dict) or not isinstance(config.get('outbounds'), list) or len(config['outbounds']) != 1:
        raise ValueError('invalid standalone configuration')
    outbound = config['outbounds'][0]
    validate_outbound(outbound)
    validate_endpoint_network(outbound, network)
    if outbound['server'] != ip or outbound['server_port'] != port:
        raise ValueError('proxy endpoint mismatch')
    level = config.get('log', {}).get('level')
    expected = standalone_config(outbound, level)
    if canonical_json(config) != canonical_json(expected):
        raise ValueError('unsafe standalone proxy configuration')
    return expected


def capture_private_file(filename, uid, limit=65536):
    """Read exactly one bounded, caller-owned regular file via nofollow dirfds."""
    from pathlib import Path
    path = Path(filename)
    if not path.is_absolute() or '..' in path.parts or not path.name:
        raise ValueError('invalid runtime path')
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC
    directory = os.open('/', flags)
    try:
        for name in path.parts[1:-1]:
            child = os.open(name, flags, dir_fd=directory)
            os.close(directory)
            directory = child
            info = os.fstat(directory)
            mode = stat.S_IMODE(info.st_mode)
            if info.st_uid not in (0, uid) or (mode & 0o022 and not (info.st_uid == 0 and mode & stat.S_ISVTX)):
                raise ValueError('unsafe runtime ancestor')
        info = os.fstat(directory)
        if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('unsafe runtime directory')
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > limit:
                raise ValueError('unsafe runtime file')
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise ValueError('oversized runtime file')
            return data
    finally:
        os.close(directory)


if __name__ == '__main__':
    import sys
    try:
        source, destination, ip, port, network = sys.argv[1:]
        uid = int(os.environ['SUDO_UID'])
        if os.geteuid() != 0 or uid <= 0:
            raise ValueError('invalid root invocation')
        data = capture_private_file(source, uid)
        expected = validate_standalone_config(strict_json(data), ip, int(port), network)
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(canonical_json(expected))
    except (ValueError, OSError, TypeError, KeyError, AttributeError, RecursionError):
        print('vpn-route: invalid private proxy runtime configuration', file=sys.stderr)
        sys.exit(2)
