"""Provider-agnostic, data-only DNS policy validation for composite tunnels.

Backward-compatible plaintext IPv4 upstreams plus explicit DNS-over-HTTPS
upstreams pinned to literal IPv4 bootstrap addresses. Both the unprivileged
compiler and the root runtime validate against this same strict contract.
"""
import ipaddress
import re
from urllib.parse import urlsplit

SUFFIX = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$')
URL_PATH = re.compile(r"^/[a-zA-Z0-9._~!$&'()*+,;=:@%/\-]*$")
MAX_UPSTREAMS = 4
MAX_RULES = 32


def ipv4(value):
    if not isinstance(value, str):
        raise ValueError('DNS server address must be an IPv4 literal')
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError('invalid DNS IPv4 address') from exc
    if (address.version != 4 or address.is_unspecified or address.is_loopback
            or address.is_multicast or address.is_link_local or str(address) != value):
        raise ValueError('unsupported DNS IPv4 address')
    return value


def upstream_address(entry):
    return entry if isinstance(entry, str) else entry['bootstrap_ip']


def normalize_upstream(entry):
    """DoH URLs must never require DNS bootstrap or trust user TLS bypasses."""
    if isinstance(entry, str):
        return ipv4(entry)
    if not isinstance(entry, dict) or set(entry) != {'transport', 'url', 'bootstrap_ip'}:
        raise ValueError('DNS upstream must be an IPv4 string or exact DoH object')
    if entry['transport'] != 'doh' or not isinstance(entry['url'], str):
        raise ValueError('unsupported DNS transport')
    if not 1 <= len(entry['url']) <= 1024:
        raise ValueError('invalid DoH URL length')
    try:
        url = urlsplit(entry['url'])
        host, port = url.hostname, url.port
    except ValueError as exc:
        raise ValueError('invalid DoH URL') from exc
    if (url.scheme != 'https' or not host or url.username is not None
            or url.password is not None or port not in (None, 443)
            or url.query or url.fragment or not url.path or not URL_PATH.fullmatch(url.path)
            or url.netloc.count('@') or not SUFFIX.fullmatch(host)
            or any(ch in entry['url'] for ch in ('\r', '\n', '\t', '\\'))):
        raise ValueError('DoH requires https://hostname[:443]/path without credentials, query or fragment')
    # Only ASCII names are accepted; TLS verification checks the exact name.
    address = ipv4(entry['bootstrap_ip'])
    return {'transport': 'doh', 'url': entry['url'], 'bootstrap_ip': address}


def proxy_payload_networks(outbound):
    """Match native NetworkList.Build on a structurally validated outbound."""
    network = outbound.get('network')
    if not network:
        return {'tcp', 'udp'}
    return {network} if isinstance(network, str) else set(network)


TCP_ONLY_DNS_ERROR = 'Composite DNS policy requires UDP but the selected proxy supports TCP only; use a DoH upstream for this VPN role'
UDP_ONLY_DNS_ERROR = 'Composite DNS policy requires TCP but the selected proxy supports UDP only; select a compatible DNS upstream'


def normalize_policy(dns, connections, default, split=None, split_routes=None, *, proxy_configs=None):
    """Return canonical DNS policy and pinned resolver IP -> VPN role.

    A server can be reached over one and only one tunnel; no system fallback.
    Optional split and split_routes retain the legacy caller contract; DNS
    coverage is checked for every selected VPN independently of app routes.
    """
    if (not isinstance(dns, dict) or set(dns) != {'default_servers', 'rules'}
            or not isinstance(dns['default_servers'], list)
            or not 1 <= len(dns['default_servers']) <= MAX_UPSTREAMS
            or not isinstance(dns['rules'], list) or len(dns['rules']) > MAX_RULES):
        raise ValueError('DNS requires default_servers and rules')
    roles = set(connections)
    if (not isinstance(default, str) or default not in roles
            or (split is not None and (not isinstance(split, str)
                                       or split not in roles or default == split))):
        raise ValueError('invalid DNS routing roles')
    paths = {}
    # These are compiled/captured validated outbounds, not manifest endpoint
    # transport metadata. WG/AWG retain their existing DNS contract.
    payload_networks = {role: proxy_payload_networks(config['outbounds'][0])
                        for role, config in (proxy_configs or {}).items()}

    def add_servers(entries, role):
        converted = [normalize_upstream(entry) for entry in entries]
        networks = payload_networks.get(role, {'tcp', 'udp'})
        for entry in converted:
            if isinstance(entry, str) and 'udp' not in networks:
                raise ValueError(TCP_ONLY_DNS_ERROR)
            if not isinstance(entry, str) and 'tcp' not in networks:
                raise ValueError(UDP_ONLY_DNS_ERROR)
        # A DoH outage must never cause an automatic fallback to plaintext
        # for the same DNS domain group. The user chooses one transport.
        if len({isinstance(e, str) for e in converted}) > 1:
            raise ValueError('mixed plaintext/DoH upstreams in one group are forbidden')
        for entry in converted:
            ip = upstream_address(entry)
            if ip in paths and paths[ip] != role:
                raise ValueError('DNS server assigned to two different tunnels: ' + ip)
            paths[ip] = role
        return converted

    default_servers = add_servers(dns['default_servers'], default)
    rules, seen_suffixes = [], set()
    for rule in dns['rules']:
        if (not isinstance(rule, dict) or set(rule) != {'via', 'suffixes', 'servers'}
                or not isinstance(rule['via'], str) or rule['via'] not in roles
                or not isinstance(rule['suffixes'], list)
                or not 1 <= len(rule['suffixes']) <= MAX_RULES
                or not isinstance(rule['servers'], list)
                or not 1 <= len(rule['servers']) <= MAX_UPSTREAMS):
            raise ValueError('invalid DNS rule')
        suffixes = []
        for suffix in rule['suffixes']:
            if (not isinstance(suffix, str) or not SUFFIX.fullmatch(suffix)
                    or suffix.lower() in seen_suffixes):
                raise ValueError('unsafe or overlapping DNS suffix')
            suffixes.append(suffix.lower())
            seen_suffixes.add(suffix.lower())
        # Canonicalize suffixes and validate upstreams with the same contract.
        rules.append({'via': rule['via'], 'suffixes': suffixes,
                      'servers': add_servers(rule['servers'], rule['via'])})
    # No DoH/UDP endpoint may equal the transport endpoint of either VPN.
    endpoints = {peer['endpoint'] for peer in connections.values()}
    if set(paths).intersection(endpoints):
        raise ValueError('DNS server may not equal VPN endpoint')
    for address, role in paths.items():
        allowed = list(ipaddress.collapse_addresses(
            ipaddress.ip_network(a, strict=False) for a in connections[role]['allowed']))
        if not any(ipaddress.ip_address(address) in network for network in allowed):
            prefix = 'split ' if role == split else ''
            raise ValueError(prefix + 'DNS server not covered by AllowedIPs: ' + address)
    return {'default_servers': default_servers, 'rules': rules}, paths
