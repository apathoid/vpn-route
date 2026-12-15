"""Pure composite policy normalization, not an executable runtime manifest.

The generalized shape is not admitted to the runtime before native feasibility.
Connection metadata and native protected destinations are independently
validated by their respective owners; this module has no network effects.
"""
import ipaddress
import re

ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$')
LABEL = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$')
HOST = '@host'  # Outside the legacy connection identifier grammar.
# Input-work bounds, not claims about native tunnel capacity.
MAX_CONNECTIONS = 4096
MAX_RULES = 4096
MAX_INPUT_DESTINATIONS = 4096
MAX_COMPILED_ROUTES = 4096
MAX_DOMAIN_SUFFIXES = 4096


def subnet(value, allow_default=False):
    if not isinstance(value, str):
        raise ValueError('invalid destination CIDR')
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError('invalid destination CIDR: ' + repr(value)) from exc
    if (net.version != 4 or (net.prefixlen == 0 and not allow_default)
            or net.is_multicast or net.is_loopback or net.is_link_local
            or net.is_unspecified and net.prefixlen > 0):
        raise ValueError('unsupported destination CIDR: ' + repr(value))
    return str(net)


def normalize_destinations(values):
    if (not isinstance(values, list) or not values
            or len(values) > MAX_INPUT_DESTINATIONS
            or any(not isinstance(value, str) for value in values)):
        raise ValueError('invalid destination list')
    networks = list(ipaddress.collapse_addresses(
        ipaddress.ip_network(subnet(value)) for value in values))
    # A union of individually valid inputs must not produce a default route.
    for network in networks:
        subnet(str(network))
    if len(networks) > MAX_COMPILED_ROUTES:
        raise ValueError('too many distinct split routes after CIDR normalization')
    return [str(network) for network in networks]


def first_uncovered_route(destinations, allowed_ips):
    """Check coverage by the union, not the spelling of individual prefixes."""
    allowed_union = list(ipaddress.collapse_addresses(
        ipaddress.ip_network(a, strict=False) for a in allowed_ips))
    for destination in destinations:
        network = ipaddress.ip_network(destination, strict=False)
        if not any(network.subnet_of(allowed) for allowed in allowed_union):
            return network
    return None


def normalize_domain(value):
    """An ASCII label sequence, not a glob or IP literal."""
    if not isinstance(value, str):
        raise ValueError('invalid domain suffix')
    name = value.removesuffix('.')
    if not 1 <= len(name) <= 253 or any(
            not LABEL.fullmatch(label) for label in name.split('.')):
        raise ValueError('invalid domain suffix')
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name.lower()
    raise ValueError('IP literal is not a domain suffix')


def normalize_routing(connections, routing):
    """Canonical routing data, with explicit order independent of JSON keys.

    Connection values belong to the profile/captured-config contract.
    This checks identifiers and routing declarations, not native capabilities.
    """
    if (not isinstance(connections, dict)
            or not 1 <= len(connections) <= MAX_CONNECTIONS
            or any(not isinstance(role, str) or not ID.fullmatch(role)
                   for role in connections)):
        raise ValueError('invalid connection identifiers')
    if not isinstance(routing, dict) or set(routing) != {'default', 'rules'}:
        raise ValueError('routing requires default and rules')
    default, rules = routing['default'], routing['rules']
    if (not isinstance(default, str) or default not in connections
            or not isinstance(rules, list) or len(rules) > MAX_RULES):
        raise ValueError('invalid default VPN or routing rules')

    static, domains, priority = {}, {}, []
    seen_directions = set()
    destination_count = domain_count = 0
    for rule in rules:
        if (not isinstance(rule, dict) or 'via' not in rule
                or not set(rule) <= {'via', 'destinations', 'domains'}):
            raise ValueError('invalid routing rule')
        via = rule['via']
        if not isinstance(via, str) or (via != HOST and via not in connections):
            raise ValueError('unknown routing direction')
        destinations = rule.get('destinations', [])
        suffixes = rule.get('domains', [])
        if (not isinstance(destinations, list) or not isinstance(suffixes, list)
                or not (destinations or suffixes)):
            raise ValueError('routing rule requires destinations or domains')
        destination_count += len(destinations)
        domain_count += len(suffixes)
        if (destination_count > MAX_INPUT_DESTINATIONS
                or domain_count > MAX_DOMAIN_SUFFIXES):
            raise ValueError('routing policy input limit exceeded')
        if via not in seen_directions:
            priority.append(via)
            seen_directions.add(via)
        if destinations:
            static.setdefault(via, []).extend(destinations)
        if suffixes:
            domains.setdefault(via, set()).update(
                normalize_domain(value) for value in suffixes)

    static = {via: normalize_destinations(values)
              for via, values in static.items()}
    if sum(map(len, static.values())) > MAX_COMPILED_ROUTES:
        raise ValueError('too many compiled routes')
    # CIDRs are disjoint within each direction. A sorted interval sweep
    # detects cross-direction overlap without a quadratic pairwise scan.
    intervals = []
    for via, values in static.items():
        for value in values:
            network = ipaddress.ip_network(value)
            intervals.append((int(network.network_address),
                              int(network.broadcast_address), via))
    end = -1
    for start, stop, _ in sorted(intervals):
        if start <= end:
            raise ValueError('overlapping static destinations across directions')
        end = stop

    owners = {}
    for via, suffixes in domains.items():
        for suffix in suffixes:
            if suffix in owners and owners[suffix] != via:
                raise ValueError('overlapping domain suffixes across directions')
            owners[suffix] = via
    canonical = {}
    for suffix in sorted(owners, key=lambda s: (s.count('.'), s)):
        via = owners[suffix]
        labels = suffix.split('.')
        parents = {owners[parent] for i in range(1, len(labels))
                   if (parent := '.'.join(labels[i:])) in owners}
        if parents - {via}:
            raise ValueError('overlapping domain suffixes across directions')
        if not parents:
            canonical.setdefault(via, []).append(suffix)
    return {
        'default': default,
        'static_routes': static,
        'domain_routes': {via: sorted(values) for via, values in canonical.items()},
        'direction_priority': priority,
    }


def validate_normalized_routing(connections, policy):
    """Independently rederive canonical routing from an untrusted manifest.

    JSON object key order is irrelevant; explicit direction_priority carries
    the original first-appearance order. Never accept caller-supplied native
    identifiers. Connection metadata/coverage and actual native resources
    are checked separately by their owners.
    """
    if (not isinstance(policy, dict)
            or set(policy) != {'default', 'static_routes', 'domain_routes',
                               'direction_priority'}):
        raise ValueError('invalid normalized routing keys')
    static = policy['static_routes']
    domains = policy['domain_routes']
    order = policy['direction_priority']
    if (not isinstance(static, dict) or not isinstance(domains, dict)
            or not isinstance(order, list) or len(order) > MAX_RULES
            or any(not isinstance(via, str) for via in order)
            or len(set(order)) != len(order)
            or set(order) != set(static) | set(domains)):
        raise ValueError('invalid normalized routing directions')
    rules = []
    for via in order:
        rule = {'via': via}
        for field, mapping in (('destinations', static), ('domains', domains)):
            if via in mapping:
                values = mapping[via]
                if not isinstance(values, list) or not values:
                    raise ValueError('empty or invalid normalized routing list')
                rule[field] = values
        rules.append(rule)
    canonical = normalize_routing(connections, {'default': policy['default'],
                                                'rules': rules})
    if canonical != policy:
        raise ValueError('noncanonical normalized routing')
    return canonical
