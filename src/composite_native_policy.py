"""Deterministic native Linux policy for generalized composite routing.

Data-only. Inputs are independently validated in composite_privileged.
Kernel RPDB, nftables and dnsmasq execute the policy; no custom DNS/flow state.
A v2 manifest alone cannot authorize network setup or admission.
"""
import ipaddress
import json

HOST = "@host"
MARK_BASE = 0x200
TABLE_BASE = 100
RULE_BASE = 1000
DUMMY_NAME = "vrseed"


def q(value):
    return json.dumps(value, ensure_ascii=True)


def validate_interface(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 15
            or not all(c.isascii() and (c.isalnum() or c in "_-.") for c in value)):
        raise ValueError("invalid native interface")
    return value


def selected_sources(connections):
    """The first validated IPv4 interface address supplies a tunnel source."""
    return {role: str(ipaddress.ip_interface(peer["addresses"][0]).ip)
            for role, peer in connections.items()}


def build(connections, routing, ifaces, wan_iface, wan_source, gateway, dns_paths):
    """Return one atomic nftables program and explicit iproute2 operations.

    The default VPN route is main FIB; other static CIDRs use main too.
    Dynamic directions use namespace-local tables/terminal prohibit rules.
    A non-transmitting dummy main-default route is only present when learned
    routing requires a usable initial FIB lookup under default-link failure.
    """
    if set(ifaces) != set(connections) or routing["default"] not in ifaces:
        raise ValueError("native policy role mismatch")
    for iface in [*ifaces.values(), wan_iface]:
        validate_interface(iface)
    if len(set(ifaces.values()) | {wan_iface}) != len(ifaces) + 1:
        raise ValueError("duplicate native interface")
    wan_source = str(ipaddress.IPv4Address(wan_source))
    gateway = str(ipaddress.IPv4Address(gateway))
    sources = selected_sources(connections)
    static = routing["static_routes"]
    dynamic = routing["domain_routes"]
    direction_order = [role for role in routing["direction_priority"]
                       if role in dynamic and role != HOST]
    if HOST in dynamic:
        direction_order.append(HOST)
    # Native sets are allocated by original validated backend index, not
    # dictionary iteration or JSON sorting. Host reserves the next slot.
    role_index = {role: peer["index"] for role, peer in connections.items()}
    if any(type(n) is not int or n < 0 or n >= 4096 for n in role_index.values()):
        raise ValueError("invalid native connection indices")
    role_index[HOST] = len(connections)
    static_names = {role: "static_" + str(role_index[role]) for role in static}
    dynamic_names = {role: "learned_" + str(role_index[role]) for role in dynamic}
    # No extra mark/table for dynamic default: main FIB already selects it.
    marked = [role for role in direction_order if role != routing["default"]]
    if len(marked) > 4096:
        raise ValueError("too many dynamic native directions")
    marks = {role: MARK_BASE + role_index[role] for role in marked}
    tables = {role: TABLE_BASE + role_index[role] for role in marked}
    sources[HOST] = wan_source
    ifaces = dict(ifaces)
    ifaces[HOST] = wan_iface
    nft = ["table inet vpn_route_guard {"]
    for role, name in static_names.items():
        cidrs = static[role]
        nft.append(" set " + name + " { type ipv4_addr; flags interval; elements = { "
                   + ", ".join(cidrs) + " }; }")
    for name in dynamic_names.values():
        nft.append(" set " + name + " { type ipv4_addr; size 4096; }")

    endpoints = []
    for peer in connections.values():
        for protocol in ("tcp", "udp"):
            if peer["network"] in (protocol, "both"):
                endpoints.append((peer["endpoint"], protocol, peer["port"]))
    endpoints = sorted(set(endpoints))
    pinned = sorted(dns_paths.items())
    endpoint_ips = sorted({item[0] for item in endpoints})

    # OUTPUT chain protects every destination independently of the FIB.
    nft.append(" chain output { type filter hook output priority 50; policy drop;")
    nft.append('  oifname "lo" accept')
    if any(peer["kind"] == "proxy" for peer in connections.values()):
        nft.append("  ip daddr 127.0.0.1 ct status dnat counter accept")
    nft.append('  meta nfproto ipv6 drop')
    for address, proto, port in endpoints:
        nft.append(f"  ip daddr {address} {proto} dport {port} "
                   f"oifname {q(wan_iface)} accept")
    for address in endpoint_ips:
        nft.append(f"  ip daddr {address} drop")
    for address, role in pinned:
        nft.append(f"  ip daddr {address} oifname {q(ifaces[role])} accept")
        nft.append(f"  ip daddr {address} drop")
    for role, name in static_names.items():
        if role == HOST:
            for vpn in direction_order:
                if vpn != HOST:
                    nft.append(f"  ip daddr @{name} ip daddr @{dynamic_names[vpn]} drop")
        nft.append(f"  ip daddr @{name} oifname {q(ifaces[role])} accept")
        nft.append(f"  ip daddr @{name} drop")
    for role in direction_order:
        name = dynamic_names[role]
        nft.append(f"  ip daddr @{name} oifname {q(ifaces[role])} accept")
        nft.append(f"  ip daddr @{name} drop")
    for role in connections:
        if role != routing["default"]:
            nft.append(f"  oifname {q(ifaces[role])} drop")
    nft.append(f"  oifname {q(ifaces[routing['default']])} accept")
    nft.append('  counter drop comment "vpn-route:v2-output"')
    nft.append(" }")

    if dynamic:
        nft.append(" chain classify { type route hook output priority mangle; policy accept;")
        for address in endpoint_ips:
            nft.append(f"  ip daddr {address} return")
        for address, _ in pinned:
            nft.append(f"  ip daddr {address} return")
        for name in static_names.values():
            nft.append(f"  ip daddr @{name} return")
        for role in direction_order:
            if role in marks:
                nft.append(f"  ip daddr @{dynamic_names[role]} "
                           f"meta mark set {marks[role]} return")
            else:
                nft.append(f"  ip daddr @{dynamic_names[role]} return")
        nft.append(" }")

    # The final packet check occurs AFTER srcnat, where the actual source
    # and final egress are observable. It deliberately does not exempt
    # established conntrack traffic; stale flows may terminate.
    nft.append(" chain final { type filter hook postrouting priority 110; policy drop;")
    nft.append('  oifname "lo" accept')
    nft.append('  meta nfproto ipv6 drop')
    for address, proto, port in endpoints:
        nft.append(f"  ip daddr {address} {proto} dport {port} "
                   f"oifname {q(wan_iface)} ip saddr {wan_source} accept")
    for address in endpoint_ips:
        nft.append(f"  ip daddr {address} drop")
    for address, role in pinned:
        nft.append(f"  ip daddr {address} oifname {q(ifaces[role])} "
                   f"ip saddr {sources[role]} accept")
        nft.append(f"  ip daddr {address} drop")
    for role, name in static_names.items():
        if role == HOST:
            for vpn in direction_order:
                if vpn != HOST:
                    nft.append(f"  ip daddr @{name} ip daddr @{dynamic_names[vpn]} drop")
        nft.append(f"  ip daddr @{name} oifname {q(ifaces[role])} "
                   f"ip saddr {sources[role]} accept")
        nft.append(f"  ip daddr @{name} drop")
    for role in direction_order:
        name = dynamic_names[role]
        nft.append(f"  ip daddr @{name} oifname {q(ifaces[role])} "
                   f"ip saddr {sources[role]} accept")
        nft.append(f"  ip daddr @{name} drop")
    nft.append(f"  oifname {q(ifaces[routing['default']])} "
               f"ip saddr {sources[routing['default']]} accept")
    nft.append('  counter drop comment "vpn-route:v2-final"')
    nft.append(" }")

    if marked:
        nft.append(" chain translate { type nat hook postrouting priority srcnat; policy accept;")
        for role in marked:
            nft.append(f"  ip daddr @{dynamic_names[role]} oifname {q(ifaces[role])} "
                       f"snat ip to {sources[role]}")
        nft.append(" }")
    nft.append("}")

    static_routes = []
    for role, cidrs in static.items():
        for cidr in cidrs:
            if role == HOST:
                static_routes.append(("route", "replace", cidr,
                                      "via", gateway, "dev", wan_iface,
                                      "src", wan_source))
            else:
                static_routes.append(("route", "replace", cidr, "dev", ifaces[role]))
    dynamic_routes = []
    for order, role in enumerate(marked):
        table = str(tables[role])
        mark = hex(marks[role])
        via = (("via", gateway, "dev", wan_iface, "src", wan_source)
               if role == HOST else ("dev", ifaces[role], "src", sources[role]))
        dynamic_routes.append(("route", "replace", "default", *via, "table", table))
        pref = RULE_BASE + 2 * order
        dynamic_routes.append(("rule", "add", "pref", str(pref), "fwmark",
                               mark, "lookup", table))
        dynamic_routes.append(("rule", "add", "pref", str(pref + 1), "fwmark",
                               mark, "prohibit"))
    dns_flags = [f"--nftset=/{suffix}/4#inet#vpn_route_guard#{dynamic_names[role]}"
                 for role in dynamic for suffix in dynamic[role]]
    return {
        "nft": "\n".join(nft) + "\n",
        "static_routes": static_routes,
        "dynamic_routes": dynamic_routes,
        "dns_flags": dns_flags,
        "marked": marked,
        "dynamic": bool(dynamic),
        "has_dynamic_direct": HOST in dynamic,
        "has_static_direct": HOST in static,
        "sources": sources,
        "tables": tables,
        "marks": marks,
    }


def build_host_transit(table, host_iface, host_index, wan_source, connections,
                       static_paths, dynamic_uplink=None, *, session_tag=None):
    """Host authority for one explicit Host session; no dynamic set replication.

    The host independently restricts veth ifindex+name, namespace source,
    selected egress interface, DNAT and INPUT. Destination membership for
    dynamic Direct remains exclusively namespace-local as user approved.
    The separate inet filter forward grants coexist with the host's default
    filter policy; this session's own base chains always have final denials.
    """
    if (not isinstance(table, str) or not table.startswith("vrh_")
            or len(table) > 40 or not all(c.isascii() and
            (c.isalnum() or c == "_") for c in table)):
        raise ValueError("invalid owned host table")
    validate_interface(host_iface)
    if type(host_index) is not int or host_index < 1:
        raise ValueError("invalid host veth index")
    wan_source = str(ipaddress.IPv4Address(wan_source))
    if dynamic_uplink is not None:
        validate_interface(dynamic_uplink)
    for cidr, iface in static_paths:
        if str(ipaddress.ip_network(cidr, strict=True)) != cidr:
            raise ValueError("invalid scoped static Direct prefix")
        validate_interface(iface)
    ingress = f"iif {host_index} iifname {q(host_iface)}"
    egress = f"oif {host_index} oifname {q(host_iface)}"
    lines = [f"table inet {table} {{",
             " chain input { type filter hook input priority 50; policy accept;",
             f"  {ingress} counter drop",
             " }",
             " chain forward { type filter hook forward priority 50; policy accept;",
             f"  {ingress} ct status dnat counter drop"]
    grants = []
    tag = session_tag if session_tag is not None else table
    if not isinstance(tag, str) or not (
            tag == table or (
                tag.startswith('vpn-route:vo_vr')
                and len(tag) < 100
                and all(char.isascii() and (char.isalnum() or char in ':_-')
                        for char in tag))):
        raise ValueError('invalid session host ownership tag')

    def append_transport(proto, endpoint, port):
        lines.append(f"  {ingress} ip saddr {wan_source} ip daddr {endpoint} "
                     f"{proto} dport {port} counter accept")
    for peer in connections.values():
        for proto in ("tcp", "udp"):
            if peer["network"] in (proto, "both"):
                append_transport(proto, peer["endpoint"], peer["port"])
    for cidr, iface in static_paths:
        lines.append(f"  {ingress} ip saddr {wan_source} "
                     f"oifname {q(iface)} ip daddr {cidr} counter accept")
        grants.append(("insert", "rule", "inet", "filter", "forward",
                       "iif", str(host_index), "iifname", host_iface,
                       "ip", "saddr", wan_source, "oifname", iface,
                       "ip", "daddr", cidr, "counter", "accept",
                       "comment", f'"{tag}:static:out"'))
    if dynamic_uplink is not None:
        lines.append(f"  {ingress} ip saddr {wan_source} "
                     f"oifname {q(dynamic_uplink)} counter accept")
        grants.append(("insert", "rule", "inet", "filter", "forward",
                       "iif", str(host_index), "iifname", host_iface,
                       "ip", "saddr", wan_source, "oifname", dynamic_uplink,
                       "counter", "accept",
                       "comment", f'"{tag}:dynamic:out"'))
    lines.append(f"  {ingress} counter drop")
    lines.append(f"  {egress} ip daddr {wan_source} "
                 "ct state established,related counter accept")
    lines.append(f"  {egress} counter drop")
    lines.extend([" }", "}"])
    # Host-side filter forward policy may be drop. Existing host rules
    # still require explicit return grants, while the independent session
    # chain above rejects incoming packets outside this session's scope.
    grants.append(("insert", "rule", "inet", "filter", "forward",
                   "oif", str(host_index), "oifname", host_iface,
                   "ip", "daddr", wan_source,
                   "ct", "state", "established,related",
                   "counter", "accept", "comment", f'"{tag}:return"'))
    return {"table": table, "nft": "\n".join(lines) + "\n",
            "forward_rules": grants, "tag": tag}
