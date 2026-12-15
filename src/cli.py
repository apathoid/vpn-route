#!/usr/bin/env python3
"""Unprivileged profile loader and vopono session launcher."""
import argparse
import importlib.util
import contextlib
import fcntl
import hashlib
import selectors
import struct
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import time
import errno
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import stat
from urllib.parse import urlsplit

KINDS = {"vmess", "vless", "trojan", "shadowsocks"}
AWG_MARKERS = frozenset({"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5", "headerprotectionkey", "contentpaddingaddition", "randomtrailers", "disablecookies"})
AWG_INTERFACE_KEYS = AWG_MARKERS | {"privatekey", "listenport", "fwmark", "address", "dns", "mtu"}
AWG_PEER_KEYS = {"publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"}


def is_amneziawg(path):
    # A .conf under wireguard/ can be AmneziaWG. Recognize the protocol by
    # interface obfuscation keys, never by a provider name or directory name.
    # Use the same bounded regular-file reader as execution. Do not retain
    # discovery bytes for later manual group members.
    section = ""
    for line in capture_bytes(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line.lower() in ("[interface]", "[peer]"):
            section = line.lower()
        elif section == "[interface]" and "=" in line:
            if line.split("=", 1)[0].strip().lower() in AWG_MARKERS:
                return True
    return False

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
WG_ENDPOINT = re.compile(r"^(\s*Endpoint\s*=\s*)([^\s#]+)(\s*(?:#.*)?)$", re.I)


def fail(message):
    raise ValueError(message)


def profile_dir():
    return Path(os.environ["VPN_ROUTE_PROFILE_DIR"]).expanduser()


def composite_module():
    source = Path(os.environ.get("VPN_ROUTE_COMPOSITE_MODULE", str(Path(__file__).with_name("composite.py"))))
    spec = importlib.util.spec_from_file_location("vpn_route_composite", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ProfileCaptureError(ValueError):
    """Expected inability to capture a bounded regular profile file."""


def manual_profiles(*, allow_duplicates=False):
    """Discover profiles recursively under wireguard/, amneziawg/ and proxy/.

    The transport directory is not part of the public profile name:
    proxy/provider/uk.json -> provider/uk. Directory components must be safe
    shell-friendly names; directory symlinks are not traversed.
    """
    root = profile_dir()
    result = {}
    for directory, suffix, kind in (("wireguard", ".conf", "wireguard"),
                                    ("amneziawg", ".conf", "amneziawg"),
                                    ("proxy", ".json", "proxy"),
                                    ("routes", ".json", "composite")):
        base = root / directory
        if not base.is_dir():
            continue
        for current, dirs, files in os.walk(base, followlinks=False):
            folder = Path(current)
            dirs[:] = sorted(d for d in dirs if NAME.fullmatch(d)
                             and not (folder / d).is_symlink())
            for filename in sorted(files):
                path = folder / filename
                if path.suffix != suffix or not NAME.fullmatch(path.stem):
                    continue
                try:
                    info = path.lstat()
                except OSError:
                    # os.walk already observed the name. Retain its identity,
                    # even if it disappeared or cannot be inspected now.
                    info = None
                if info is not None and not stat.S_ISREG(info.st_mode):
                    continue
                parts = (*folder.relative_to(base).parts, path.stem)
                name = "/".join(parts)
                if name in result and allow_duplicates:
                    continue
                if name in result:
                    fail(f"Duplicate profile name: {name} (across wireguard/, amneziawg/ and proxy/)")
                # None is an unavailable catalog entry, never a backend.
                # Preserve the name for selection, completion and collisions.
                try:
                    if info is None:
                        raise ProfileCaptureError("Profile configuration unavailable")
                    if info.st_size > 1024 * 1024:
                        raise ProfileCaptureError("Profile exceeds 1 MiB")
                    detected = "amneziawg" if (kind == "wireguard" and is_amneziawg(path)) else kind
                except (OSError, UnicodeDecodeError, ProfileCaptureError):
                    detected = None
                result[name] = (detected, path)
    return dict(sorted(result.items()))


def subscription_module():
    # The packaged path is immutable. Source-tree invocation uses sibling modules.
    directory = os.environ.get("VPN_ROUTE_SUBSCRIPTION_MODULES", str(Path(__file__).parent))
    if directory not in sys.path:
        sys.path.insert(0, directory)
    import subscriptions
    return subscriptions


def profiles():
    result = manual_profiles()
    subscriptions = subscription_module()
    try:
        store = subscriptions.SubscriptionStore(profile_dir())
        names = store.names()
    except (ValueError, OSError):
        print("vpn-route: subscription state unavailable", file=sys.stderr)
        return result
    for name in names:
        try:
            document = store.load(name)
            try:
                subscriptions.validate_public_names(document)
            except subscriptions.StateError:
                print(f"vpn-route: subscription {name} has sensitive profile names; update or remove it", file=sys.stderr)
                continue
            managed = {name + "/" + slug: ("proxy", ProfileBytes(subscriptions.encode(entry["outbound"])))
                       for slug, entry in document["profiles"].items()}
        except FileNotFoundError:
            continue
        except (ValueError, OSError):
            print(f"vpn-route: invalid subscription state: {name}", file=sys.stderr)
            continue
        collisions = result.keys() & managed.keys()
        if collisions:
            fail(f"Duplicate profile name: {min(collisions)} (manual and managed)")
        result.update(managed)
    return dict(sorted(result.items()))


def profile_name(words):
    """Canonical path for profile arguments; accepts both spaces and slashes."""
    parts = [part for word in words for part in word.split("/")]
    if not parts or any(not NAME.fullmatch(part) for part in parts):
        fail("Invalid profile path; use names separated by spaces or '/'")
    return "/".join(parts)


def select_profile(tokens, entries):
    """Consume the longest matching profile path before the application's argv.

    '--' disambiguates a flat profile from a nested one when an executable
    happens to have the same name as one of its nested children.
    """
    limit = tokens.index("--") if "--" in tokens else len(tokens)
    for count in range(limit, 0, -1):
        try:
            candidate = profile_name(tokens[:count])
        except ValueError:
            # Remaining words may be application options, paths or URLs.
            continue
        if candidate in entries:
            return candidate, tokens[count:]
    # Surface a useful error for an incomplete group rather than trying to
    # launch its first word as a flat profile.
    if tokens:
        first = profile_name(tokens[:1])
        if any(key.startswith(first + "/") for key in entries):
            fail(f"Incomplete or unknown profile in group {first!r}; use 'vpn-route list'")
        fail(f"Unknown profile {first!r}. Available: {', '.join(entries)}")
    fail("Missing profile")


def resolve_ipv4(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", host):
            fail("Invalid endpoint hostname")
        try:
            addresses = socket.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            fail(f"Unable to resolve {host}: {exc}")
        if not addresses:
            fail(f"No IPv4 A record: {host}")
        ip = ipaddress.ip_address(addresses[0][4][0])
    if ip.version != 4 or ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local:
        fail(f"Invalid public endpoint IPv4: {ip}")
    # Private endpoints are supported (e.g. a corporate WireGuard server).
    return str(ip)


def valid_port(port):
    if type(port) is not int or not 1 <= port <= 65535:
        fail("Endpoint port must be an integer between 1 and 65535")
    return port


def read_wireguard(src, directory):
    raw = src.read_text(encoding="utf-8")
    lines = raw.splitlines(keepends=True)
    endpoints = []
    dns = None
    section = None
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped.lower()
        if section == "[interface]" and re.match(r"^\s*DNS\s*=", line, re.I):
            dns_values = line.split("=", 1)[1].split("#", 1)[0].strip()
            if dns_values:
                dns = dns_values.split(",")[0].strip()
        m = WG_ENDPOINT.match(line.rstrip("\n"))
        if m:
            endpoints.append((i, m))
    if len(endpoints) != 1:
        fail("WireGuard profile must contain exactly one Peer Endpoint = hostname:port")
    idx, match = endpoints[0]
    endpoint = match.group(2)
    if endpoint.count(":") != 1:
        fail("WireGuard Endpoint must have hostname:port (IPv4-only mode)")
    host, portstr = endpoint.rsplit(":", 1)
    port = valid_port(int(portstr)) if portstr.isdecimal() else fail("Invalid WG Endpoint port")
    ip = resolve_ipv4(host)
    newline = "\n" if lines[idx].endswith("\n") else ""
    lines[idx] = f"{match.group(1)}{ip}:{port}{match.group(3)}{newline}"
    conf = directory / "wireguard.conf"
    conf.write_text("".join(lines), encoding="utf-8")
    conf.chmod(0o600)
    if dns:
        try:
            dns = str(ipaddress.ip_address(dns))
        except ValueError:
            fail("[Interface] DNS must contain an IP address, not a hostname")
    return conf, ip, port, "udp", dns


def read_amneziawg(src, directory, *, resolver=None, require_full_tunnel=True,
                   config_name="amneziawg.conf", metadata_name="amneziawg-meta.json",
                   details=False):
    """Pin an AWG endpoint and remove awg-quick directives from awg setconf.

    A user-controlled input cannot inject PostUp/PreDown shell commands or
    request arbitrary routing. This adapter intentionally supports single-peer,
    full-tunnel IPv4 profiles; IPv6 is disabled in the vopono namespace.
    """
    if src.stat().st_size > 1024 * 1024:
        fail("AmneziaWG profile exceeds 1 MiB")
    section = None
    seen_sections = set()
    sections = {"[Interface]": {}, "[Peer]": {}}
    for number, line in enumerate(src.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.lower() in ("[interface]", "[peer]"):
            key = "[Interface]" if stripped.lower() == "[interface]" else "[Peer]"
            if section is not None and key in seen_sections:
                fail("AmneziaWG supports a single [Interface] and [Peer]")
            section = key
            seen_sections.add(key)
            continue
        if section is None or "=" not in line:
            fail(f"Invalid AmneziaWG config line {number}")
        key, value = (part.strip() for part in line.split("=", 1))
        allowed = AWG_INTERFACE_KEYS if section == "[Interface]" else AWG_PEER_KEYS
        if key.lower() not in allowed:
            fail(f"Unsupported AmneziaWG {section} option {key!r}; hooks/scripts are not allowed")
        if not value or key.lower() in sections[section]:
            fail(f"Missing or duplicate AmneziaWG option {key!r}")
        sections[section][key.lower()] = (key, value)
    if seen_sections != set(sections):
        fail("AmneziaWG requires exactly one [Interface] and one [Peer]")
    iface = sections["[Interface]"]
    peer = sections["[Peer]"]
    for key in ("privatekey", "address"):
        if key not in iface:
            fail(f"AmneziaWG missing Interface {key}")
    for key in ("publickey", "endpoint", "allowedips"):
        if key not in peer:
            fail(f"AmneziaWG missing Peer {key}")
    if not AWG_MARKERS.intersection(iface):
        fail("Not an AmneziaWG profile: missing obfuscation parameters")

    address_values = [value.strip() for value in iface["address"][1].split(",")]
    try:
        addresses = [ipaddress.ip_interface(value) for value in address_values]
    except ValueError as exc:
        fail(f"Invalid AmneziaWG Address: {exc}")
    ipv4_addresses = [str(value) for value in addresses if value.version == 4]
    if not ipv4_addresses:
        fail("AmneziaWG profile needs an IPv4 Address")
    try:
        allowed_ips = [ipaddress.ip_network(value.strip(), strict=False)
                       for value in peer["allowedips"][1].split(",")]
    except ValueError as exc:
        fail(f"Invalid AmneziaWG AllowedIPs: {exc}")
    ipv4_allowed = [str(network) for network in allowed_ips if network.version == 4]
    if not ipv4_allowed or (require_full_tunnel and "0.0.0.0/0" not in ipv4_allowed):
        fail("AmneziaWG requires IPv4 AllowedIPs (full-tunnel for standalone profiles)")
    endpoint = peer["endpoint"][1]
    if endpoint.count(":") != 1:
        fail("AmneziaWG Endpoint must be a hostname:port (IPv4-only)")
    host, port_text = endpoint.rsplit(":", 1)
    port = valid_port(int(port_text)) if port_text.isdecimal() else fail("Invalid AWG Endpoint port")
    ip = (resolver or resolve_ipv4)(host)

    dns = None
    if "dns" in iface:
        for text in iface["dns"][1].split(","):
            try:
                entry = ipaddress.ip_address(text.strip())
            except ValueError:
                fail("AmneziaWG DNS must contain only IP addresses")
            if entry.version == 4 and dns is None:
                dns = str(entry)
    mtu = 1280
    if "mtu" in iface:
        raw_mtu = iface["mtu"][1]
        if not raw_mtu.isascii() or not raw_mtu.isdecimal():
            fail("AmneziaWG MTU must be an integer")
        mtu = int(raw_mtu)
        if not 576 <= mtu <= 1500:
            fail("AmneziaWG MTU must be between 576 and 1500")

    # Only awg setconf-compatible options survive into the generated config.
    # No shell hooks, Address, MTU, DNS or arbitrary commands reach privileged code.
    with (directory / config_name).open("w", encoding="utf-8") as file:
        file.write("[Interface]\n")
        for key, (original, value) in iface.items():
            if key not in ("address", "dns", "mtu"):
                file.write(f"{original} = {value}\n")
        file.write("\n[Peer]\n")
        for key, (original, value) in peer.items():
            file.write(f"{original} = {ip}:{port}" if key == "endpoint" else f"{original} = {value}")
            file.write("\n")
    conf = directory / config_name
    conf.chmod(0o600)
    metadata = directory / metadata_name
    metadata.write_text(json.dumps({"addresses": ipv4_addresses, "mtu": mtu}) + "\n", encoding="utf-8")
    metadata.chmod(0o600)
    if details:
        return {"kind": "amneziawg", "config": str(conf), "endpoint": ip,
                "port": port, "network": "udp", "addresses": ipv4_addresses,
                "mtu": mtu, "allowed": ipv4_allowed, "dns": [dns] if dns else []}
    return conf, ip, port, "udp", dns


def proxy_contract_module():
    source = Path(os.environ.get("VPN_ROUTE_PROXY_CONTRACT", str(Path(__file__).with_name("proxy_composite_contract.py"))))
    spec = importlib.util.spec_from_file_location("vpn_route_proxy_contract", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def compile_composite_proxy(src, target, resolver):
    """Adapt an existing proxy outbound to a route-managed, isolated TUN.

    The application and privileged helper never inherit the profile's routing,
    DNS or TUN settings: composite routing owns those independently.
    """
    if src.stat().st_size > 1024 * 1024:
        fail('Proxy profile too large')
    module = proxy_contract_module()
    try:
        document = module.strict_json(src.read_bytes())
    except (ValueError, RecursionError):
        # Expected input decoding/parsing errors; do not disclose raw JSON.
        raise ValueError("Invalid or unsupported proxy profile") from None
    outbound, endpoint, port, network = module.prepare_outbound(document, resolver)
    index = int(target.stem.rsplit('-', 1)[1])
    config, iface, address = module.tunnel_config(outbound, index)
    target.write_text(json.dumps(config, ensure_ascii=False, sort_keys=True) + "\n", encoding='utf-8')
    target.chmod(0o600)
    return {'kind':'proxy', 'config':str(target), 'endpoint':endpoint,
            'port':port, 'network':network, 'addresses':[address], 'mtu':1500,
            'allowed':['0.0.0.0/0'], 'dns':[]}


def read_proxy(src, directory):
    contract = proxy_contract_module()
    try:
        obj = contract.strict_json(src.read_bytes())
        protocol = obj.get("type") if isinstance(obj, dict) else None
        if protocol not in ("vless", "vmess", "trojan", "shadowsocks"):
            fail("Invalid or unsupported proxy protocol")
        outbound, ip, port, network = contract.prepare_outbound(obj, resolve_ipv4)
        config = contract.standalone_config(outbound, os.environ.get("VPN_ROUTE_LOG_LEVEL", "warn"))
        file = directory / "sing-box.json"
        data = contract.canonical_json(config)
        if len(data) > 65536:
            fail("Proxy runtime configuration too large")
        file.write_bytes(data)
        file.chmod(0o600)
    except (ValueError, TypeError, KeyError, OSError, AttributeError, RecursionError) as exc:
        if str(exc) == "proxy endpoint resolution failed":
            fail("proxy endpoint resolution failed")
        fail("Invalid or unsupported proxy profile")
    try:
        subprocess.run([os.environ["VPN_ROUTE_SINGBOX_BIN"], "check", "-c", str(file)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (KeyError, OSError, subprocess.SubprocessError):
        fail("Invalid or unsupported " + protocol + " profile (sing-box schema check)")
    return file, ip, port, network, "172.19.0.2"


# Only fixed messages emitted by our code may cross the diagnostics boundary.
# Do not redact arbitrary native output or replay a previous startup's log.
SAFE_STARTUP_REASONS = (
    "Composite profile: invalid DNS rule",
    "unsafe DNS policy: invalid DNS rule",
    "Composite profile: Composite DNS policy requires UDP but the selected proxy supports TCP only; use a DoH upstream for this VPN role",
    "unsafe DNS policy: Composite DNS policy requires UDP but the selected proxy supports TCP only; use a DoH upstream for this VPN role",
    "Composite profile: Composite DNS policy requires TCP but the selected proxy supports UDP only; select a compatible DNS upstream",
    "unsafe DNS policy: Composite DNS policy requires TCP but the selected proxy supports UDP only; select a compatible DNS upstream",
    "backend output reader startup failed",
    "backend output cleanup incomplete",
    "Profile changed during tunnel startup",
    "Profile disappeared during tunnel startup",
    "Invalid or unsupported proxy profile",
    "Invalid or unsupported vless profile (sing-box schema check)",
    "Invalid or unsupported vmess profile (sing-box schema check)",
    "Invalid or unsupported trojan profile (sing-box schema check)",
    "Invalid or unsupported shadowsocks profile (sing-box schema check)",
    "invalid private proxy runtime configuration",
    "privileged sing-box schema check failed",
    "sing-box rejected composite TUN config",
    "sing-box exited before TUN initialization",
    "sing-box TUN initialization timed out",
    "sing-box exited unexpectedly",
    "unsafe composite proxy configuration",
    "unsafe composite proxy endpoint mismatch",
    "tunnel validation failed; application was NOT launched.",
    "Namespace guardian did not become ready",
    "Namespace guardian exited unexpectedly",
    "privileged helper exited unexpectedly",
    "helper readiness revoked",
    "namespace egress closure unconfirmed",
    "unable to revoke helper readiness",
    "scoped forwarding cleanup failed",
    "backend process cleanup failed",
    "AmneziaWG interface cleanup failed",
    "runtime cleanup incomplete",
    "AmneziaWG process exited unexpectedly",
    "amneziawg-go exited unexpectedly",
    "sing-box process exited unexpectedly",
    "DNS forwarder exited unexpectedly",
    "DoH forwarder exited unexpectedly",
    "proxy endpoint resolution failed",
    "unsafe composite proxy TUN configuration",
    "refusing entry: namespace kill switch is missing",
    "refusing entry: namespace guard is not accepting applications",
    "refusing namespace not owned by invoking user",
    "namespace entry must start on host",
    "namespace not found",
    "Shared tunnel is unavailable or shutting down; retry startup",
    "Invalid composite connection reference",
    "Invalid composite connection references",
    "Invalid composite dependencies",
    "Invalid or unresolved proxy endpoint",
    "Profile too large",
    "Profile exceeds 1 MiB",
    "Profile configuration unavailable",
    "Profile kind changed during capture",
    "Invalid composite configuration",
    "Composite dependency configuration unavailable",
)


def read_diagnostic_tail(path, *, offset=0):
    """Best-effort bounded read of a regular diagnostic file, without FIFO waits."""
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return b""
        end = os.lseek(fd, 0, os.SEEK_END)
        if offset >= end:
            return b""
        os.lseek(fd, max(offset, end - 16384), os.SEEK_SET)
        return os.read(fd, 16384)
    except OSError:
        return b""
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def safe_startup_reason(paths, *, offset=0):
    allowed = {"vpn-route: " + reason: reason for reason in SAFE_STARTUP_REASONS}
    allowed.update({reason: reason for reason in SAFE_STARTUP_REASONS})
    allowed.update({"vpn-route composite: " + reason: reason for reason in SAFE_STARTUP_REASONS})
    allowed.update({"vpn-route: Namespace guardian did not become ready: " + reason: reason
                    for reason in SAFE_STARTUP_REASONS})
    for path in paths:
        data = read_diagnostic_tail(path, offset=offset).decode("utf-8", errors="replace")
        reasons = [allowed[line] for line in reversed(data.splitlines()) if line in allowed]
        # Do not let a generic final cleanup error hide the explicit failure
        # of both egress protection operations in this same startup/log slice.
        if "namespace egress closure unconfirmed" in reasons:
            return "namespace egress closure unconfirmed"
        if reasons:
            return reasons[0]
    return None


CRITICAL_CLEANUP_REASONS = (
    "namespace egress closure unconfirmed",
    "unable to revoke helper readiness",
    "scoped forwarding cleanup failed",
    "backend process cleanup failed",
    "runtime cleanup incomplete",
)


def safe_cleanup_reasons(paths, *, offset=0):
    """Fixed critical notices only, across all owned bounded log tails."""
    observed = set()
    for path in paths:
        for line in read_diagnostic_tail(path, offset=offset).decode("utf-8", errors="replace").splitlines():
            for reason in CRITICAL_CLEANUP_REASONS:
                if line in (reason, "vpn-route: " + reason, "vpn-route composite: " + reason,
                            "vpn-route: Namespace guardian did not become ready: " + reason):
                    observed.add(reason)
    return [reason for reason in CRITICAL_CLEANUP_REASONS if reason in observed]


def encode_command(argv):
    # vopono application parameter is parsed as a shellwords string, not argv.
    return " ".join(shlex.quote(a) for a in argv)


# The manager lives in the unprivileged user's XDG_RUNTIME_DIR. No privileged
# socket is exposed: sudo remains restricted to vpn-route-privileged.
SHARED_IDLE_SECONDS = 30


def runtime_dir():
    base = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}")
    if not base.is_dir() or base.stat().st_uid != os.getuid():
        fail("XDG_RUNTIME_DIR must exist and belong to the current user")
    root = base / "vpn-route"
    root.mkdir(mode=0o700, exist_ok=True)
    if root.is_symlink() or root.stat().st_uid != os.getuid() or (root.stat().st_mode & 0o077):
        fail("Insecure vpn-route runtime directory")
    return root


def session_key(name):
    # A hash ensures safe UNIX socket path lengths and distinguishes installs
    # that use different profile directories.
    directory = str(profile_dir().resolve(strict=False))
    return hashlib.sha256((directory + "\0" + name).encode()).hexdigest()[:20]


def session_paths(name):
    root = runtime_dir()
    key = session_key(name)
    return root / (key + ".sock"), root / (key + ".lock"), root / (key + ".log")



def isolated_registry_dir():
    """Per-user isolated sessions. Never trust entries from arbitrary directories."""
    directory = runtime_dir() / "isolated"
    directory.mkdir(mode=0o700, exist_ok=True)
    if directory.is_symlink() or directory.stat().st_uid != os.getuid() or (directory.stat().st_mode & 0o077):
        fail("Insecure isolated session registry")
    return directory


def process_identity(pid):
    """Return Linux process start ticks, or None for dead/zombie processes.

    Compare start ticks, not just PIDs: a crashed process can be replaced by
    an unrelated process with the same PID before the next status call.
    """
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        fields = stat[stat.rindex(") ") + 2:].split()
        if fields[0] in ("Z", "X", "x"):
            return None
        return int(fields[19])  # /proc/PID/stat field 22: starttime
    except (OSError, ValueError, IndexError):
        return None


def session_alive(metadata):
    """Observe the existing guardian, never create a second supervisor."""
    pid = metadata.get("guardian_pid")
    if pid is None:
        return True  # legacy isolated status records / rootless fixtures
    ticks = process_identity(pid) if type(pid) is int and pid > 0 else None
    return (ticks is not None
            and ticks == metadata.get("guardian_start_ticks")
            and isinstance(metadata.get("guardian_ready"), str)
            and Path(metadata["guardian_ready"]).is_file()
            and ("guardian_helper_ready" not in metadata or
                 (isinstance(metadata["guardian_helper_ready"], str) and
                  Path(metadata["guardian_helper_ready"]).is_file())))


def session_failure_reason(metadata):
    marker = metadata.get("guardian_ready")
    if marker:
        directory = Path(marker).parent
        reason = safe_startup_reason([directory / "privileged.log", directory / "vopono.log"])
        if reason:
            return reason
    return "Namespace guardian exited unexpectedly"


def namespace_exists(namespace):
    """Confirm the named namespace is still present, without sudo."""
    return (isinstance(namespace, str)
            and re.fullmatch(r"vo_vr[0-9a-f]{6}-u[0-9]+", namespace) is not None
            and (Path("/run/netns") / namespace).exists())


@contextlib.contextmanager
def isolated_registration(metadata, *, cancel=None):
    """Register an isolated tunnel for the exact lifetime of its application.

    Publish a complete file atomically, without replacing an existing entry.
    A crashed parent leaves an entry, but status validates PID+starttime and
    the actual namespace and prunes that entry when it is no longer active.
    """
    directory = isolated_registry_dir()
    namespace = metadata["namespace"]
    if not re.fullmatch(r"vo_vr[0-9a-f]{6}-u[0-9]+", namespace):
        fail("Invalid isolated namespace name")
    identity = process_identity(os.getpid())
    if identity is None:
        fail("Cannot identify isolated session owner")
    entry = {"mode": "isolated", **metadata, "pid": os.getpid(),
             "start_ticks": identity, "created_at": time.time(),
             "profile_dir": str(profile_dir().resolve(strict=False))}
    destination = directory / (namespace + ".json")
    # Own the temporary inode before publication. Atomic no-clobber linking
    # prevents overwriting another invocation's entry; even an exception just
    # after link() returns is covered by the same inode-scoped cleanup.
    fd = temp_path = owned = None
    try:
        with (cancel.defer() if cancel else contextlib.nullcontext()):
            if cancel:
                cancel.check()
            fd, temp_path = tempfile.mkstemp(prefix=".entry-", suffix=".tmp", dir=directory)
            info = os.fstat(fd)
            owned = (info.st_dev, info.st_ino)
        if cancel:
            cancel.check()
        with os.fdopen(fd, "w", encoding="utf-8", closefd=False) as stream:
            json.dump(entry, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if cancel:
            cancel.check()
        os.link(temp_path, destination)
        os.unlink(temp_path)
        if cancel:
            cancel.check()
        yield
    finally:
        with (cancel.defer() if cancel else contextlib.nullcontext()):
            try:
                if temp_path is not None:
                    Path(temp_path).unlink(missing_ok=True)
                if owned is not None:
                    try:
                        info = destination.lstat()
                    except FileNotFoundError:
                        pass
                    else:
                        if (info.st_dev, info.st_ino) == owned:
                            destination.unlink(missing_ok=True)
            finally:
                # The open inode cannot be reused while we verify ownership.
                if fd is not None:
                    os.close(fd)


def isolated_status():
    """Return only live isolated sessions and prune abandoned records."""
    active = []
    directory = isolated_registry_dir()
    current_root = str(profile_dir().resolve(strict=False))
    for path in sorted(directory.glob("vo_vr*-u*.json")):
        if path.is_symlink():
            continue
        try:
            if path.stat().st_size > 8192:
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            pid = data.get("pid")
            namespace = data.get("namespace")
            valid = (type(pid) is int and pid > 0
                     and path.name == namespace + ".json"
                     and data.get("mode") == "isolated"
                     and data.get("profile_dir") == current_root
                     and isinstance(data.get("profile"), str)
                     and isinstance(data.get("kind"), str)
                     and type(data.get("port")) is int
                     and isinstance(data.get("ip"), str)
                     and process_identity(pid) == data.get("start_ticks")
                     and session_alive(data)
                     and namespace_exists(namespace))
            if valid:
                active.append(data)
            else:
                # Avoid deleting entries for another profile root using the
                # same user runtime directory; they are handled by that root.
                if data.get("profile_dir") == current_root:
                    path.unlink(missing_ok=True)
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
            # A corrupted record is not evidence of a live tunnel.
            # Remove only records in our private registry, never a namespace.
            path.unlink(missing_ok=True)
            continue
    return active


def shared_status():
    """Discover live shared managers, including profiles removed from disk."""
    active = []
    for path in sorted(runtime_dir().glob("*.sock")):
        if path.is_symlink() or not path.is_socket():
            continue
        try:
            conn, data = connect_manager(path, timeout=0.25, purpose="status")
            with conn:
                if (isinstance(data.get("profile"), str)
                    and path.name == session_key(data["profile"]) + ".sock"
                    and isinstance(data.get("kind"), str)
                    and namespace_exists(data.get("namespace"))
                    and isinstance(data.get("ip"), str)
                    and type(data.get("port")) is int):
                    active.append({**data, "mode": "shared"})
        except (OSError, ConnectionError, ValueError, json.JSONDecodeError, KeyError):
            continue
    return active

class ProfileBytes:
    """Immutable content used by both digest and the existing profile compilers."""
    def __init__(self, data, dependencies=None):
        self.data = bytes(data)
        self.dependencies = dependencies if dependencies is not None else {}

    def read_bytes(self):
        return self.data

    def read_text(self, encoding="utf-8"):
        return self.data.decode(encoding).replace("\r\n", "\n").replace("\r", "\n")

    def stat(self):
        from types import SimpleNamespace
        return SimpleNamespace(st_size=len(self.data))


def capture_bytes(source):
    if isinstance(source, ProfileBytes):
        return source
    # Refuse a nonregular or symlink replacement between discovery and capture.
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ProfileCaptureError("Profile configuration unavailable")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(1024 * 1024 + 1)
    finally:
        os.close(fd)
    if len(data) > 1024 * 1024:
        raise ProfileCaptureError("Profile exceeds 1 MiB")
    return ProfileBytes(data)


def composite_document(captured):
    try:
        return json.loads(captured.read_text())
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        fail("Invalid composite configuration")


def capture_profile(kind, source, entries=None):
    if kind is None:
        fail("Profile configuration unavailable")
    if isinstance(source, ProfileBytes) and (kind != "composite" or source.dependencies):
        return source
    captured = capture_bytes(source)
    if kind != "composite":
        # The manual WG file may change between classification and capture.
        # Reject a changed backend instead of executing under a stale kind.
        if kind == "wireguard":
            try:
                if is_amneziawg(captured):
                    fail("Profile kind changed during capture")
            except UnicodeDecodeError:
                fail("Profile configuration unavailable")
        elif kind == "amneziawg":
            try:
                if isinstance(source, Path) and source.is_relative_to(profile_dir() / "wireguard"):
                    if not is_amneziawg(captured):
                        fail("Profile kind changed during capture")
                else:
                    captured.read_text()
            except UnicodeDecodeError:
                fail("Profile configuration unavailable")
        return captured
    document = composite_document(captured)
    refs = document.get("connections") if isinstance(document, dict) else None
    if not isinstance(refs, dict) or len(refs) != 2 or not all(isinstance(v, str) for v in refs.values()):
        fail("Invalid composite dependencies")
    known = profiles() if entries is None else entries
    dependencies = {}
    for reference in refs.values():
        if reference not in known or known[reference][0] == "composite":
            fail("Missing or unsupported composite dependency: " + reference)
        dep_kind, dep_source = known[reference]
        if dep_kind is None:
            fail("Composite dependency configuration unavailable")
        dependencies[reference] = (dep_kind, capture_profile(dep_kind, dep_source, known))
    return ProfileBytes(captured.data, dependencies)


def profile_digest(path):
    if not isinstance(path, ProfileBytes):
        kind = "composite" if path.is_relative_to(profile_dir() / "routes") else "ordinary"
        path = capture_profile(kind, path)
    digest = hashlib.sha256(path.read_bytes())
    # Preserve the existing digest format for unchanged manual profiles.
    if path.dependencies:
        document = json.loads(path.read_text())
        for reference in sorted(document["connections"].values()):
            kind, src = path.dependencies[reference]
            digest.update(reference.encode()); digest.update(kind.encode()); digest.update(src.read_bytes())
    return digest.hexdigest()


def nss_default(kind, supplied):
    """Decide NSS isolation by explicit flag and backend requirements, not name.

    Standalone profiles default to no application NSS overlay. Composite
    profiles isolate host NSS by default to protect split DNS; both behaviors
    can be explicitly overridden with --nss-isolate / --no-nss-isolate.
    """
    return (kind == "composite") if supplied is None else supplied


def app_command(app, nss_isolate, *, composite=False):
    if not nss_isolate:
        return app
    # Keep the standalone WireGuard/AmneziaWG/sing-box behavior exactly as
    # before composite routing. In particular, do not mask systemd-resolved:
    # /etc/resolv.conf may point inside that directory on NixOS.
    args = [os.environ["VPN_ROUTE_BWRAP_BIN"], "--dev-bind", "/", "/",
            "--tmpfs", "/run/nscd", "--tmpfs", "/var/run/nscd"]
    if composite and Path("/run/systemd/resolve").is_dir():
        # Composite policies route DNS through their own loopback dnsmasq.
        # Hide the host systemd-resolved socket to prevent host NSS bypass.
        args += ["--tmpfs", "/run/systemd/resolve"]
        # Some NixOS systems symlink /etc/resolv.conf to the directory we just
        # masked. Recreate the resolved target as a private resolver file so
        # glibc's nss-dns fallback can reach the composite's 127.0.0.1:53.
        destination = Path("/etc/resolv.conf").resolve(strict=False)
        if destination.is_relative_to(Path("/run/systemd/resolve")):
            source = os.environ.get("VPN_ROUTE_COMPOSITE_RESOLV_CONF")
            if not source or not Path(source).is_file():
                fail("Missing private composite resolver configuration")
            args += ["--ro-bind", source, str(destination)]
    return [*args, "--", *app]


def run_user_application(namespace, app, *, diagnostic=None):
    # Each attachment has its own environment; it never inherits another
    # application or the manager's session variables.
    with tempfile.TemporaryDirectory(prefix="vpn-route-env-", dir=runtime_dir()) as tmp:
        env_file = Path(tmp) / "environment.json"
        user_env = dict(os.environ)
        user_env["VOPONO_NS"] = namespace
        env_file.write_text(json.dumps(user_env, ensure_ascii=False), encoding="utf-8")
        env_file.chmod(0o600)
        enter = ["/run/wrappers/bin/sudo", "-n", os.environ["VPN_ROUTE_PRIVILEGED_BIN"],
                 "--enter", namespace, str(env_file), "--", *app]
        if diagnostic is not None and diagnostic.get("cancel"):
            cancel = diagnostic["cancel"]
            if diagnostic.get("quiet"):
                # The check executes only a fixed native curl command. No
                # application/PTY relay or pipe: bound what we inspect, and
                # discard the private file together with the existing env.
                log_path = Path(tmp) / "check-stderr"
                try:
                    with log_path.open("wb") as log:
                        status = cancel.foreground(enter, stdout=subprocess.DEVNULL, stderr=log)
                finally:
                    reason = safe_startup_reason([log_path])
                    if reason:
                        check_warning(reason, diagnostic)
                    for critical in safe_cleanup_reasons([log_path]):
                        if critical != reason:
                            check_warning(critical, diagnostic)
                return status
            return cancel.foreground(enter)
        previous = signal.getsignal(signal.SIGINT)
        try:
            # The foreground child must process Ctrl+C, not our supervisor.
            signal.signal(signal.SIGINT, lambda _sig, _frame: None)
            return subprocess.call(enter)
        finally:
            signal.signal(signal.SIGINT, previous)


def timing_start():
    return time.monotonic() if os.environ.get("VPN_ROUTE_DEBUG_TIMING") == "1" else None


def timing_end(stage, started_at):
    if started_at is not None:
        try:
            print(f"vpn-route: timing {stage} {time.monotonic()-started_at:.3f}s",
                  file=sys.stderr)
        except OSError:
            # Opt-in diagnostics must not change the execution outcome.
            pass


def emit_teardown_timings(path):
    if os.environ.get("VPN_ROUTE_DEBUG_TIMING") != "1":
        return
    # The existing private helper log may contain native output. Never
    # replay it: accept only the fixed stage names and numeric durations.
    try:
        for line in read_diagnostic_tail(path).splitlines():
            if re.fullmatch(rb"vpn-route: timing teardown/(?:forwarding|backend|interface) [0-9]{1,12}\.[0-9]{2}s", line):
                print(line.decode("ascii"), file=sys.stderr)
    except OSError:
        pass


@contextlib.contextmanager
def timing_stage(stage):
    started_at = timing_start()
    try:
        yield
    finally:
        timing_end(stage, started_at)


@contextlib.contextmanager
def tunnel_session(name, kind, src, owner_pid, *, diagnostic=None):
    cancel = diagnostic.get("cancel") if diagnostic else None
    quiet = diagnostic.get("quiet") if diagnostic else False
    os.umask(0o077)
    started_at = timing_start()
    src = capture_profile(kind, src)
    with tempfile.TemporaryDirectory(prefix="vpn-route-tunnel-", dir=runtime_dir()) as tmp:
        work = Path(tmp)
        if kind == "composite":
            module = composite_module()
            # Each backend contributes a policy compiler adapter; the route core
            # only consumes normalized tunnel metadata.
            def awg_adapter(path, target, resolver):
                return read_amneziawg(
                    path, target.parent, resolver=resolver, require_full_tunnel=False,
                    config_name=target.name, metadata_name=target.stem + ".meta.json",
                    details=True)
            conf, plan = module.compile_policy(
                src, src.dependencies, work, resolve_ipv4,
                adapters={"amneziawg": awg_adapter, "proxy": compile_composite_proxy})
            ip, port, network, dns = "none", 1, "both", "127.0.0.1"
        elif kind == "wireguard":
            conf, ip, port, network, dns = read_wireguard(src, work)
        elif kind == "amneziawg":
            conf, ip, port, network, dns = read_amneziawg(src, work)
        else:
            conf, ip, port, network, dns = read_proxy(src, work)
        # Preserve the exact proxy protocol in status, not only the backend
        # category "proxy". Persist it while the original profile is present.
        protocol = (json.loads(conf.read_text(encoding="utf-8"))["outbounds"][0]["type"]
                    if kind == "proxy" else "composite" if kind == "composite" else kind)
        timing_end("prepare/resolve", started_at)
        started_at = timing_start()
        namespace = "vo_vr" + secrets.token_hex(3)
        actual_namespace = f"{namespace}-u{os.getuid()}"
        # Network readiness is indicated by installed kill switch + helper.
        # Probing the public HTTPS endpoint is optional, since it can add
        # repeated 7-second timeouts before every application launch.
        probe_url = os.environ.get("VPN_ROUTE_PROBE_URL", "")
        stop_fifo = work / "stop.fifo"
        os.mkfifo(stop_fifo, 0o600)
        cmd = [os.environ["VPN_ROUTE_SESSION_BIN"], kind, str(conf), ip, str(port), network,
               probe_url, str(stop_fifo), str(owner_pid), "hold"]
        if started_at is not None and kind != "composite":
            cmd.append("--timing")
        vopono = [os.environ["VPN_ROUTE_VOPONO_BIN"], "exec", "--firewall", "nftables",
                  "--disable-ipv6", "--custom-netns-name", namespace]
        if kind == "wireguard":
            vopono += ["--protocol", "wireguard", "--custom", str(conf)]
        else:
            vopono += ["--provider", "None", "--no-killswitch"]
        if dns:
            vopono += ["--dns", dns]
        vopono += [encode_command(cmd)]
        endpoint_label = (", ".join(f"{key}={peer['endpoint']}:{peer['port']}" for key, peer in plan['connections'].items())
                          if kind == "composite" else f"{ip}:{port} ({network})")
        if not quiet:
            print(f"vpn-route: {name} [{kind}] {endpoint_label}, namespace {namespace}", file=sys.stderr)
        vopono_log = work / "vopono.log"
        guardian = None
        stop_fd = None
        session_metadata = None
        # A SIGTERM delivered while Popen returns must not strand the child
        # before the enclosing cleanup owns its handle.
        deferred = False
        previous = None
        def defer_term(_sig, _frame):
            nonlocal deferred
            deferred = True
        try:
            if (cancel is None and threading.current_thread() is threading.main_thread()
                    and callable(signal.getsignal(signal.SIGTERM))):
                previous = signal.signal(signal.SIGTERM, defer_term)
            try:
                with (cancel.defer() if cancel else contextlib.nullcontext()), vopono_log.open("wb") as log:
                    if cancel:
                        cancel.check()
                    guardian = subprocess.Popen(vopono, stdin=subprocess.PIPE,
                                                stdout=log, stderr=subprocess.STDOUT,
                                                start_new_session=True)
            finally:
                if previous is not None:
                    signal.signal(signal.SIGTERM, previous)
            if cancel:
                cancel.check()
            if deferred:
                signal.raise_signal(signal.SIGTERM)
            deadline = time.monotonic() + 105
            ready_file = work / "session-ready"
            while time.monotonic() < deadline:
                if guardian.poll() is not None:
                    break
                if stop_fd is None:
                    try:
                        stop_fd = os.open(stop_fifo, os.O_WRONLY | os.O_NONBLOCK)
                    except OSError as exc:
                        if exc.errno != errno.ENXIO:
                            raise
                if stop_fd is not None and ready_file.is_file() and (work / "helper-ready").is_file():
                    break
                time.sleep(0.1)
            if (stop_fd is None or guardian.poll() is not None or not ready_file.is_file()
                    or not (work / "helper-ready").is_file()):
                if quiet or kind in ("proxy", "composite"):
                    reason = safe_startup_reason([work / "privileged.log", vopono_log])
                    fail("Namespace guardian did not become ready" + (": " + reason if reason else ""))
                diagnostics = []
                for path in (work / "privileged.log", vopono_log):
                    data = read_diagnostic_tail(path)
                    if data:
                        diagnostics.append(f"{path.name}:\n" + data.decode("utf-8", errors="replace")[-6000:])
                fail("Namespace guardian did not become ready. " + "\n".join(diagnostics))
            if not quiet:
                print(f"vpn-route: tunnel ready ({kind} {endpoint_label})", file=sys.stderr)
            timing_end("namespace/firewall/startup", started_at)
            session_metadata = {"namespace": actual_namespace, "profile": name, "kind": kind,
                   "protocol": protocol, "ip": ip, "port": port, "network": network,
                   "endpoint_summary": endpoint_label,
                   "guardian_pid": guardian.pid,
                   "guardian_start_ticks": process_identity(guardian.pid),
                   "guardian_ready": str(ready_file),
                   "guardian_helper_ready": str(work / "helper-ready")}
            yield session_metadata
        finally:
            teardown_started = timing_start()
            if guardian is not None:
                # A revoking guardian may already have closed its stop reader.
                # In that case EPIPE is not permission to kill vopono while
                # its privileged helper is still shutting down.
                cleanup_signals = {}
                if threading.current_thread() is threading.main_thread():
                    for sig in (signal.SIGINT, signal.SIGTERM):
                        cleanup_signals[sig] = signal.signal(sig, cancel.record if cancel else signal.SIG_IGN)
                try:
                    observed = stop_fd is not None or (work / "owner.fifo").is_fifo()
                    # Use the old pre-guardian grace period to discover a late
                    # FIFO reader; don't kill a guardian once it owns a helper.
                    until = time.monotonic() + 12
                    while stop_fd is None and guardian.poll() is None:
                        try:
                            stop_fd = os.open(stop_fifo, os.O_WRONLY | os.O_NONBLOCK)
                            observed = True
                        except OSError:
                            observed = (work / "owner.fifo").is_fifo()
                            if observed or time.monotonic() >= until:
                                break
                            time.sleep(0.1)
                    if stop_fd is not None:
                        try:
                            os.write(stop_fd, b"stop\n")
                        except OSError:
                            pass
                        os.close(stop_fd)
                    if observed:
                        # Keep the owner and runtime files alive through
                        # helper cleanup. No forced timeout on active teardown.
                        status = guardian.wait()
                    else:
                        # No guardian was observed within the grace period.
                        if guardian.stdin is not None:
                            guardian.stdin.close()
                        if guardian.poll() is None:
                            guardian.terminate()
                        try:
                            status = guardian.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            guardian.kill()
                            status = guardian.wait()
                    if guardian.stdin is not None and observed:
                        guardian.stdin.close()
                    if status:
                        if session_metadata is not None:
                            session_metadata["guardian_cleanup_failed"] = True
                        reason = safe_startup_reason([work / "privileged.log", vopono_log])
                        check_warning(reason or "Namespace guardian cleanup failed", diagnostic)
                        for critical in safe_cleanup_reasons([work / "privileged.log", vopono_log]):
                            if critical != reason:
                                check_warning(critical, diagnostic)
                    emit_teardown_timings(work / "privileged.log")
                finally:
                    for sig, handler in cleanup_signals.items():
                        signal.signal(sig, handler)
                    timing_end("teardown", teardown_started)


def connect_manager(path, timeout=1.0, *, purpose="attach", expected_pid=None, diagnostic=None):
    """Open a typed session. Only `attach` holds the shared namespace alive.

    Send the purpose before receiving metadata: a status/control socket must
    never be mistaken for an application, not even during its greeting.
    """
    if purpose not in ("attach", "status", "control"):
        raise ValueError("Invalid shared manager connection purpose")
    cancel = diagnostic.get("cancel") if diagnostic else None
    conn = None
    try:
        # Own the socket before exposing it to asynchronous cancellation.
        # The potentially blocking connect/greeting remains interruptible.
        with (cancel.defer() if cancel else contextlib.nullcontext()):
            if cancel:
                cancel.check()
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            if cancel:
                diagnostic["attachment"] = conn
        if cancel:
            cancel.check()
        conn.settimeout(timeout)
        conn.connect(str(path))
        # The directory is private, and Linux peer credentials check guards
        # against an unexpected server even if the socket was replaced.
        peer = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        pid, uid, _gid = struct.unpack("3i", peer)
        if uid != os.getuid():
            fail("Shared manager belongs to a different UID")
        if expected_pid is not None and pid != expected_pid:
            fail("Shared startup socket belongs to another manager")
        conn.sendall((purpose + "\n").encode("ascii"))
        line = bytearray()
        while not line.endswith(b"\n") and len(line) < 8192:
            fragment = conn.recv(8192 - len(line))
            if not fragment:
                raise ConnectionError("Shared manager disconnected before greeting")
            line.extend(fragment)
        if not line.endswith(b"\n"):
            fail("Oversize shared manager greeting")
        metadata = json.loads(line)
        if not metadata.get("ok"):
            fail(metadata.get("error", "Shared manager failure"))
        conn.settimeout(None)
        return conn, metadata
    except BaseException:
        with (cancel.defer() if cancel else contextlib.nullcontext()):
            if conn is not None:
                conn.close()
            if cancel:
                diagnostic.pop("attachment", None)
        raise


SHARED_STARTUP_SECONDS = 110


def socket_identity(path):
    try:
        info = path.lstat()
        if not stat.S_ISSOCK(info.st_mode):
            fail("Refusing non-socket manager path")
        return info.st_dev, info.st_ino
    except FileNotFoundError:
        return None


def unlink_owned_socket(path, identity):
    if identity is not None and socket_identity(path) == identity:
        path.unlink(missing_ok=True)


def ensure_manager(name, kind, src, *, diagnostic=None):
    cancel = diagnostic.get("cancel") if diagnostic else None
    socket_path, lock_path, log_path = session_paths(name)
    digest = profile_digest(src)
    # The per-profile lock covers failed startup cancellation/cleanup too.
    with lock_path.open("a+b") as lock:
        # A check has an interrupting signal handler while it owns no child.
        # Do not defer across flock or wait for another invocation's cleanup.
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if cancel:
            cancel.check()
        identity = socket_identity(socket_path)
        conn = None
        try:
            conn, data = connect_manager(socket_path, **({"diagnostic": diagnostic} if cancel else {}))
            if cancel:
                cancel.check()
            if data.get("digest") != digest or data.get("kind") != kind:
                fail(f"Profile {name} changed while shared tunnel is active; close its apps and wait, or use --isolated")
            return conn, data
        except (FileNotFoundError, ConnectionRefusedError):
            if cancel:
                cancel.check()
            unlink_owned_socket(socket_path, identity)
        except (ConnectionError, OSError):
            if cancel:
                cancel.check()
            # A live manager may be withdrawing readiness. Do not unlink a
            # socket merely because a greeting timed out or was refused.
            fail("Shared tunnel is unavailable or shutting down; retry startup")
        except BaseException:
            if conn is not None:
                with (cancel.defer() if cancel else contextlib.nullcontext()):
                    conn.close()
                    if cancel:
                        diagnostic.pop("attachment", None)
            raise

        if cancel:
            cancel.check()
        proc = None
        attached = None
        handed_off = False
        cancelled = False
        previous = {}
        def request_cancel(_signum, _frame):
            nonlocal cancelled
            cancelled = True
            if cancel:
                cancel.record(_signum, _frame)

        # Defer asynchronous interruption across Popen and the greeting
        # handoff so the just-created child is always accounted for.
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM):
                previous[sig] = signal.signal(sig, request_cancel)
        try:
            deadline = time.monotonic() + SHARED_STARTUP_SECONDS
            with log_path.open("ab") as log:
                start_offset = log.seek(0, os.SEEK_END)
                if cancel:
                    cancel.check()
                proc = subprocess.Popen([sys.executable, str(Path(__file__).resolve()),
                                         "_manager", name, digest, kind], stdin=subprocess.DEVNULL,
                                        stdout=log, stderr=subprocess.STDOUT,
                                        start_new_session=True, close_fds=True)
            while not cancelled and time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                if socket_path.exists():
                    try:
                        attached, data = connect_manager(socket_path, expected_pid=proc.pid,
                                                         timeout=min(1.0, max(0.01, deadline-time.monotonic())))
                        if data.get("digest") != digest or data.get("kind") != kind:
                            fail("Profile changed during tunnel startup")
                        if cancelled:
                            break
                        # A valid greeting from our child wins the deadline race.
                        if cancel:
                            diagnostic["attachment"] = attached
                        handed_off = True
                        return attached, data
                    except (ConnectionError, OSError):
                        pass
                time.sleep(0.1)
            if cancelled:
                if cancel:
                    cancel.check()
                fail("Shared tunnel startup cancelled")
            reason = safe_startup_reason([log_path], offset=start_offset)
            fail(f"Shared tunnel {name} failed to start" + (": " + reason if reason else ""))
        finally:
            try:
                if not handed_off:
                    if attached is not None:
                        attached.close()
                    if proc is not None and proc.poll() is None:
                        check_warning("cancelling shared startup; waiting for owned runtime cleanup", diagnostic)
                        proc.terminate()
                        # Never release the startup lock while this child can
                        # still publish a socket. Native cleanup may delay return.
                        proc.wait()
                    if proc is not None:
                        reason = safe_startup_reason([log_path], offset=start_offset)
                        if reason:
                            check_warning(reason, diagnostic)
                        if diagnostic is not None:
                            for critical in safe_cleanup_reasons([log_path], offset=start_offset):
                                if critical != reason:
                                    check_warning(critical, diagnostic)
            finally:
                for sig, handler in previous.items():
                    signal.signal(sig, handler)


def manager_main(name, expected_digest, expected_kind=None):
    entries = profiles()
    if name not in entries:
        fail("Profile disappeared during tunnel startup")
    kind, src = entries[name]
    src = capture_profile(kind, src, entries)
    if (expected_kind is not None and kind != expected_kind) or profile_digest(src) != expected_digest:
        fail("Profile changed during tunnel startup")
    socket_path, _, _ = session_paths(name)
    with tunnel_session(name, kind, src, os.getpid()) as metadata:
        # Guardian identity remains internal, not part of the greeting.
        session = metadata
        metadata = {"ok": True, **{k: v for k, v in session.items() if not k.startswith("guardian_")}, "digest": expected_digest}
        greeting = (json.dumps(metadata) + "\n").encode()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.setblocking(False)
        if socket_path.exists():
            fail("Manager socket already exists")
        server.bind(str(socket_path))
        bound_identity = socket_identity(socket_path)
        os.chmod(socket_path, 0o600)
        server.listen(32)
        selector = selectors.DefaultSelector()
        selector.register(server, selectors.EVENT_READ)
        applications = set()
        controls = {}  # Control requests cannot keep the namespace alive.
        pending = {}  # Incomplete handshakes cannot keep it alive either.
        idle_since = time.monotonic()
        handshake_seconds = 2.0

        def disconnect(conn):
            nonlocal idle_since
            was_application = conn in applications
            applications.discard(conn)
            controls.pop(conn, None)
            pending.pop(conn, None)
            try:
                selector.unregister(conn)
            except (KeyError, OSError, ValueError):
                pass
            conn.close()
            if was_application and not applications:
                # Only the last *application* disconnect starts the timer.
                idle_since = time.monotonic()

        def serve(conn, received):
            """Handle a nonblocking socket read; return True on accepted stop."""
            if not received:
                disconnect(conn)  # Also handles abrupt process death (EOF).
                return False
            if conn in pending:
                data, entered = pending[conn]
                data.extend(received)
                if len(data) > 32:
                    disconnect(conn)
                    return False
                if b"\n" not in data:
                    return False
                purpose, extra = bytes(data).split(b"\n", 1)
                if extra or purpose not in (b"attach", b"status", b"control"):
                    disconnect(conn)
                    return False
                pending.pop(conn)
                if not session_alive(session):
                    disconnect(conn)
                    fail(session_failure_reason(session))
                try:
                    conn.sendall(greeting)
                except OSError:
                    disconnect(conn)
                    return False
                if purpose == b"attach":
                    applications.add(conn)
                elif purpose == b"status":
                    # One-shot read-only query: no attachment, no idle reset.
                    disconnect(conn)
                else:
                    controls[conn] = bytearray()
                return False
            if conn in controls:
                data = controls[conn]
                data.extend(received)
                if len(data) > 32 or (b"\n" in data and bytes(data) != b"stop\n"):
                    disconnect(conn)
                    return False
                if bytes(data) == b"stop\n":
                    if applications:
                        reply = b'{"ok": false, "error": "Other applications are still attached"}\n'
                    else:
                        reply = b'{"ok": true}\n'
                    try:
                        conn.sendall(reply)
                    except OSError:
                        pass
                    disconnect(conn)
                    return not applications
                return False
            # An application attachment is a lifetime token, not a control
            # channel: unexpected input cannot issue privileged operations.
            disconnect(conn)
            return False

        try:
            idle_seconds = float(os.environ.get("VPN_ROUTE_SHARED_IDLE_SECONDS", SHARED_IDLE_SECONDS))
            if not 0 <= idle_seconds <= 86400:
                fail("VPN_ROUTE_SHARED_IDLE_SECONDS must be between 0 and 86400")
            while True:
                if not session_alive(session):
                    fail(session_failure_reason(session))
                now = time.monotonic()
                for conn, (_data, accepted_at) in list(pending.items()):
                    if now - accepted_at >= handshake_seconds:
                        disconnect(conn)
                remaining = idle_seconds - (time.monotonic() - idle_since) if not applications else 1.0
                expired = not applications and remaining <= 0
                # Status/control requests never alter the deadline. In
                # particular, even continuous polling must not starve expiry.
                timeout = 0 if expired else min(1.0, max(0.0, remaining))
                if pending and not expired:
                    timeout = min(timeout, max(0.0, min(
                        accepted_at + handshake_seconds for _, accepted_at in pending.values()
                    ) - time.monotonic()))
                events = selector.select(timeout=timeout)
                stop = False
                for key, _mask in events:
                    if not session_alive(session):
                        fail(session_failure_reason(session))
                    if key.fileobj is server:
                        try:
                            conn, _ = server.accept()
                            peer = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                            _, uid, _ = struct.unpack("3i", peer)
                            if uid != os.getuid():
                                conn.close()
                                continue
                            conn.setblocking(False)
                            pending[conn] = (bytearray(), time.monotonic())
                            selector.register(conn, selectors.EVENT_READ)
                            # A client sends its purpose before waiting for the
                            # greeting; classify it immediately when possible.
                            try:
                                first = conn.recv(64)
                            except BlockingIOError:
                                first = None
                            if first is not None:
                                stop = serve(conn, first)
                                if stop:
                                    break
                        except OSError:
                            continue
                    else:
                        conn = key.fileobj
                        try:
                            received = conn.recv(64)
                        except BlockingIOError:
                            continue
                        except OSError:
                            received = b""
                        stop = serve(conn, received)
                        if stop:
                            break
                if stop:
                    break
                if expired and not applications:
                    # Process the batch queued at the deadline, then expire.
                    # Repeated status calls must not postpone teardown.
                    break
        finally:
            for conn in list(pending) + list(controls) + list(applications):
                disconnect(conn)
            selector.unregister(server)
            selector.close()
            server.close()
            unlink_owned_socket(socket_path, bound_identity)
    # Control stop is an acceptance acknowledgement, not teardown proof.
    # A manager with failed cleanup exits nonzero; the user app exit code is
    # independent and remains untouched in the isolated path.
    return 1 if session.get("guardian_cleanup_failed") else 0


def run(argv, *, entries=None, diagnostic=None):
    if not argv:
        fail("Missing profile name")
    nss_isolate = None
    shared = True
    while argv and (argv[0] in RUN_OPTIONS or argv[0] in RUN_ALIASES):
        token = argv.pop(0)
        option = RUN_ALIASES.get(token, token)
        if option in ("--shared", "--isolated"):
            shared = option == "--shared"
        elif option in ("--nss-isolate", "--no-nss-isolate"):
            nss_isolate = option == "--nss-isolate"
        # Old tty flags are accepted but ignored: terminal always inherited.
    if not argv:
        fail("Missing profile")
    if entries is None:
        with timing_stage("profile/discovery"):
            entries = profiles()
    name, app = select_profile(argv, entries)
    if app and app[0] == "--":
        app = app[1:]
    if not app:
        fail("Missing application command")
    kind, src = entries[name]
    with timing_stage("profile/capture"):
        src = capture_profile(kind, src, entries)
    check = diagnostic if diagnostic is not None and diagnostic.get("cancel") else None
    if check and check.get("save_snapshot"):
        check["digest"] = profile_digest(src)
    kwargs = {"diagnostic": check} if check else {}
    if check:
        check["cancel"].check()
    app = app_command(app, nss_default(kind, nss_isolate), composite=(kind == "composite"))
    if shared:
        conn = None
        try:
            with timing_stage("shared/admission"):
                conn, session = ensure_manager(name, kind, src, **kwargs)
            if check:
                check["cancel"].check()
            if not check or not check.get("quiet"):
                print(f"vpn-route: reusing shared namespace {session['namespace']} ({name})", file=sys.stderr)
            with timing_stage("application"):
                result = run_user_application(session["namespace"], app, **kwargs)
            # Inspect only this attachment, not a log that a new manager may
            # already have reused. No thread or modification of app TTY/exit.
            try:
                disconnected = not conn.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
            except BlockingIOError:
                disconnected = False
            except OSError:
                disconnected = True
            if disconnected:
                check_warning("shared runtime disconnected while application was running", diagnostic)
                if diagnostic is not None:
                    diagnostic["runtime_failed"] = True
            return result
        finally:
            # The greeting can be returned just as a signal arrives, before
            # the caller's tuple assignment. Keep an owned attachment until
            # this boundary, then release only this connection.
            with (check["cancel"].defer() if check else contextlib.nullcontext()):
                pending = check.pop("attachment", None) if check else None
                if conn is not None:
                    conn.close()
                elif pending is not None:
                    pending.close()
    with tunnel_session(name, kind, src, os.getpid(), **kwargs) as session:
        with isolated_registration(session, **({"cancel": check["cancel"]} if check else {})):
            if check:
                check["cancel"].check()
            with timing_stage("application"):
                result = run_user_application(session["namespace"], app, **kwargs)
            if not session_alive(session):
                check_warning(session_failure_reason(session), diagnostic)
                if diagnostic is not None:
                    diagnostic["runtime_failed"] = True
    # The guardian outcome is populated only on context-manager exit. Keep
    # it separate from the application exit code for ordinary run callers.
    if diagnostic is not None and session.get("guardian_cleanup_failed"):
        diagnostic["cleanup_failed"] = True
    return result


# Distinguish remote endpoint reachability (host-side ICMP) from actual
# application-path connectivity (HTTPS GET through the complete tunnel).
DEFAULT_CHECK_URL = "https://example.com/"


CHECK_COLORS = {"PASS": "\033[32m", "FAIL": "\033[31m"}


def check_styled(value, result, mode, stream):
    """Color only terminal diagnostics; preserve plain-text/pipe output by default."""
    if mode == "never" or (mode == "auto" and (
            os.environ.get("NO_COLOR") or os.environ.get("CLICOLOR") == "0"
            or os.environ.get("TERM") == "dumb"
            or not getattr(stream, "isatty", lambda: False)())):
        return value
    return f"{CHECK_COLORS[result]}{value}\033[0m"


def check_url(value):
    """Reject malformed probe URLs before creating any tunnel."""
    if (not isinstance(value, str) or not value or len(value) > 2048
            or any(ord(char) < 33 or ord(char) == 127 for char in value)):
        fail("Check URL must be a non-empty HTTP(S) URL without whitespace/control characters")
    try:
        parsed = urlsplit(value)
        port = parsed.port  # Detect malformed ports early.
    except ValueError as exc:
        fail(f"Invalid check URL: {exc}")
    if (parsed.scheme not in ("https", "http") or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.fragment or (port is not None and not 1 <= port <= 65535)):
        fail("Check URL must use http:// or https:// with a hostname, no credentials or fragment")
    return value


def check_endpoints(name, entries, *, snapshot=None):
    """Read endpoint addresses without touching tunnel state or writing secrets.

    This is diagnostic extraction, not a second implementation of the full
    config validator: actual setup still uses the existing profile compilers.
    """
    kind, src = snapshot if snapshot is not None else entries[name]
    if kind is None:
        fail("Profile configuration unavailable")
    if src.stat().st_size > 1024 * 1024:
        fail("Profile too large")
    if kind == "composite":
        data = composite_document(src)
        if (not isinstance(data, dict) or data.get("version") != 1
                or not isinstance(data.get("connections"), dict)
                or len(data["connections"]) != 2):
            fail("Invalid composite connection references")
        result = []
        for label, ref in data["connections"].items():
            if not isinstance(label, str) or not NAME.fullmatch(label) or not isinstance(ref, str) or ref not in entries:
                fail("Invalid composite connection reference")
            if entries[ref][0] == "composite":
                fail("Nested composite references are not supported")
            dependency = src.dependencies[ref] if isinstance(src, ProfileBytes) and src.dependencies else None
            result.extend((label, *point) for point in check_endpoints(ref, entries, snapshot=dependency))
        return result
    if kind == "proxy":
        try:
            data = proxy_contract_module().strict_json(src.read_bytes())
            if not isinstance(data, dict) or data.get("type") not in KINDS:
                fail("Invalid proxy outbound")
            host = data.get("server")
            if not isinstance(host, str) or not host:
                fail("Invalid proxy endpoint")
            port = valid_port(data.get("server_port"))
            return [(resolve_ipv4(host), port)]
        except (ValueError, OSError, TypeError, KeyError, AttributeError, RecursionError):
            fail("Invalid or unresolved proxy endpoint")
    else:
        section = None
        matches = []
        for line in src.read_text(encoding="utf-8").splitlines():
            stripped = line.strip().lower()
            if stripped in ("[interface]", "[peer]"):
                section = stripped
            if section == "[peer]":
                match = WG_ENDPOINT.match(line)
                if match:
                    matches.append(match.group(2))
        if len(matches) != 1 or matches[0].count(":") != 1:
            fail("VPN profile must contain exactly one IPv4 Peer Endpoint = host:port")
        host, port_text = matches[0].rsplit(":", 1)
        if not port_text.isdecimal():
            fail("Invalid endpoint port")
        port = valid_port(int(port_text))
    return [(resolve_ipv4(host), port)]


def check_targets(name, entries, *, force_group=False):
    """Resolve an exact profile or a recursive directory group.

    A flat profile can coexist with a group of the same name. An exact match
    wins unless --group explicitly selects its descendants. Group membership
    is determined by public profile paths, not hardcoded provider names.
    """
    children = [key for key in entries if key.startswith(name + "/")]
    if force_group:
        if not children:
            fail(f"Unknown or empty profile group {name!r}")
        return children, True
    if name in entries:
        return [name], False
    if children:
        return children, True
    fail(f"Unknown profile or group {name!r}. Available: {', '.join(entries)}")


def check_selection(options, entries):
    """Resolve all requested paths before reset, preserving positional grammar.

    Each explicit target is one slash-qualified logical path. Mixing the two
    forms is rejected, rather than guessing from the current catalog.
    """
    if options.profile and options.target:
        fail("Use a positional profile path or --target, not both")
    if not options.target:
        name = profile_name(options.profile)
        targets, group = check_targets(name, entries, force_group=options.group)
        return name, targets, group, name

    names = [profile_name([value]) for value in options.target]
    selected = {}
    for name in names:
        targets, group = check_targets(name, entries, force_group=options.group)
        for target in targets:
            selected.setdefault(target, None)
    if len(names) == 1:
        return names[0], list(selected), group, names[0]
    # The union has no single list selector. Do not invent a persisted-results
    # hint or shorten names relative to a nonexistent common group.
    return "Selected profiles", list(selected), True, None


def check_warning(message, diagnostic=None):
    if diagnostic and diagnostic.get("warn"):
        diagnostic["warn"](message)
    else:
        print("vpn-route: " + message, file=sys.stderr)


def check_profile(name, entries, options, url, *, diagnostic=None):
    """Execute one diagnostic, retaining the exact snapshot and actual status."""
    if diagnostic is None:
        diagnostic = {}
    quiet = diagnostic.get("quiet", False)
    cancel = diagnostic.get("cancel")
    if entries[name][0] is None:
        fail("Profile configuration unavailable")
    if options.ping_server:
        kind, src = entries[name]
        captured = capture_profile(kind, src, entries)
        if diagnostic.get("save_snapshot"):
            diagnostic["digest"] = profile_digest(captured)
        endpoints = check_endpoints(name, entries, snapshot=(kind, captured))
        ok = True
        for point in endpoints:
            if cancel:
                cancel.check()
            label, ip, port = (point if len(point) == 3 else (name, *point))
            try:
                argv = ["ping", "-4", "-n", "-c", "1", "-W", str(options.timeout), ip]
                if cancel:
                    code = cancel.foreground(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                             timeout=options.timeout + 2)
                else:
                    code = subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                          timeout=options.timeout + 2, check=False).returncode
                success = code == 0
            except subprocess.TimeoutExpired:
                diagnostic["reason"] = "timeout"
                success = False
            except OSError:
                check_warning("Unable to start host ICMP probe", diagnostic)
                success = False
            if not quiet:
                verdict = check_styled("ICMP reply" if success else "ICMP no reply",
                                       "PASS" if success else "FAIL", options.color, sys.stdout)
                print(f"{label}: {ip}:{port} {verdict} (not a VPN handshake)")
            ok = ok and success
        return 0 if ok else 1
    curl = ["curl", "--noproxy", "*", "--ipv4", "--fail", "--silent"]
    if not quiet:
        curl.append("--show-error")
    curl += ["--location", "--max-redirs", "3", "--connect-timeout", str(min(5, options.timeout)),
             "--max-time", str(options.timeout), "--output", "/dev/null"]
    if not quiet:
        curl += ["--write-out", "vpn-route: HTTP %{http_code}, elapsed %{time_total}s, remote %{remote_ip}\n"]
    curl += ["--", url]
    mode = "--shared" if options.shared else "--isolated"
    if not quiet:
        message = f"vpn-route: checking {url} through {name} ({'shared' if options.shared else 'isolated'} tunnel)"
        encoding = getattr(sys.stderr, "encoding", None) or "utf-8"
        print(message.encode(encoding, errors="backslashreplace").decode(encoding), file=sys.stderr)
    result = run([mode, name, "--", *curl], entries=entries, diagnostic=diagnostic)
    if result and not quiet:
        print("vpn-route: connectivity check failed; see diagnostics above", file=sys.stderr)
    if diagnostic.get("cleanup_failed"):
        diagnostic["reason"] = "cleanup"
        check_warning("Tunnel cleanup failed", diagnostic)
        return result or 1
    if diagnostic.get("runtime_failed"):
        diagnostic["reason"] = "runtime"
        check_warning("Tunnel runtime failed during check", diagnostic)
        return result or 1
    return result


def check_modules_path():
    directory = os.environ.get("VPN_ROUTE_SUBSCRIPTION_MODULES", str(Path(__file__).parent))
    if directory not in sys.path:
        sys.path.insert(0, directory)


def check_vpn(argv):
    with timing_stage("total"):
        return _check_vpn(argv)


def _check_vpn(argv):
    from datetime import datetime, timezone
    parser = help_parser("check")
    options = parser.parse_intermixed_args(argv)
    if not options.profile and not options.target:
        parser.error("a profile path or --target is required")
    if options.profile and options.target:
        parser.error("use a positional profile path or --target, not both")
    if not 1 <= options.timeout <= 60:
        fail("--timeout must be between 1 and 60 seconds")
    custom = options.url is not None
    if options.ping_server and (options.shared or custom):
        fail("--ping-server cannot be combined with --url or --shared")
    url = None if options.ping_server else check_url(options.url if custom else DEFAULT_CHECK_URL)
    with timing_stage("profile/discovery"):
        entries = profiles()
    name, targets, group, hint_name = check_selection(options, entries)
    check_modules_path()
    from check_control import CheckCancellation, CheckInterrupted
    from check_display import CheckDisplay
    check_type = "icmp" if options.ping_server else "vpn"
    quiet = not options.verbose and os.environ.get("VPN_ROUTE_DEBUG_TIMING") != "1"
    hint = ("vpn-route list -" + ("g" if options.group else "") + ("p" if options.ping_server else "")
            + "P " + shlex.quote(hint_name)) if hint_name is not None else None
    store = token = None
    cancel = CheckCancellation()
    display = CheckDisplay(sys.stderr, name, targets, group, options, hint=hint)
    with cancel:
        try:
            if not options.no_save:
                from check_state import CheckStore, CheckStateError
                try:
                    with cancel.defer():
                        store = CheckStore(profile_dir())
                        token = store.reset(targets, check_type)
                except CheckStateError:
                    cancel.check()
                    check_warning("Check state unavailable; use --no-save for an ephemeral check")
                    return 1
            single_status = 0
            with display:
                try:
                    cancel.check()
                    for target in targets:
                        cancel.check()
                        started = time.monotonic()
                        display.begin(target)
                        diagnostic = {"cancel": cancel, "quiet": quiet, "warn": display.warn,
                                      "save_snapshot": store is not None}
                        try:
                            status = check_profile(target, entries, options, url, diagnostic=diagnostic)
                        except (ValueError, OSError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
                            cancel.check()
                            # Do not expose arbitrary configuration/native log text.
                            message = next((r for r in SAFE_STARTUP_REASONS if str(exc)==r
                                            or str(exc).endswith(": "+r)), None)
                            if str(exc) == f"Profile {target} changed while shared tunnel is active; close its apps and wait, or use --isolated":
                                message = str(exc)
                            if not quiet and isinstance(exc, ValueError):
                                # Preserve the previously permitted WG/AWG
                                # diagnostic tail. Proxy/composite remain on
                                # the exact safe diagnostic boundary.
                                if entries[target][0] in ("wireguard", "amneziawg") and not isinstance(exc, json.JSONDecodeError):
                                    message = str(exc)
                            if isinstance(exc, FileNotFoundError):
                                message = "Required executable or profile file not found"
                            elif isinstance(exc, PermissionError):
                                message = "Permission denied"
                            display.warn(f"{target}: {message or 'Unable to complete check'}")
                            diagnostic["reason"] = "unknown"
                            status = 1
                        cancel.check()
                        elapsed = time.monotonic()-started
                        completed = datetime.now(timezone.utc).isoformat()
                        saved = superseded = error = False
                        # A finalized network outcome may commit before we
                        # observe a cancellation during this short transaction.
                        with cancel.defer():
                            if store is not None:
                                try:
                                    saved = store.save(target, check_type, token, kind=entries[target][0],
                                                       completed_at=completed, duration_ms=round(elapsed*1000),
                                                       exit_code=status, digest=diagnostic.get("digest"),
                                                       timeout_seconds=options.timeout,
                                                       mode=None if options.ping_server else ("shared" if options.shared else "isolated"),
                                                       custom_url=None if options.ping_server else custom,
                                                       reason=diagnostic.get("reason") or ("unknown" if status else None))
                                    superseded = not saved
                                except CheckStateError:
                                    error = True
                                    if display.snapshot.errors < 3:
                                        display.warn("Result save failed; commit outcome may be unconfirmed")
                            display.finish(target, status, elapsed, saved=saved, superseded=superseded,
                                           error=error, reason={"timeout":"Timeout","runtime":"Runtime failed",
                                                               "cleanup":"Cleanup failed"}.get(diagnostic.get("reason")))
                            single_status = status
                        cancel.check()
                except CheckInterrupted as exc:
                    with cancel.defer():
                        display.end(interrupted=True)
                    return 128+exc.signum
                with cancel.defer():
                    display.end()
                cancel.check()
            s = display.snapshot
            return (int(bool(s.failed)) if group else single_status) or int(bool(s.errors))
        except CheckInterrupted as exc:
            return 128+exc.signum


def list_profiles(argv):
    parser = help_parser("list")
    options = parser.parse_intermixed_args(argv)
    if options.group and not options.profile:
        fail("--group requires a profile group")
    if options.output == "tsv" and (options.summary or options.verbose):
        fail("--output tsv cannot be combined with --summary or --verbose")
    output = options.output
    if output == "auto":
        output = ("table" if getattr(sys.stdout, "isatty", lambda:False)()
                  else "plain" if options.summary or options.verbose else "tsv")
    entries = profiles()
    if options.profile:
        targets, _ = check_targets(profile_name(options.profile), entries, force_group=options.group)
    else:
        targets = list(entries)
    if output == "tsv" and not options.status_filter:
        for name in targets:
            print(f"{name}\t{entries[name][0] or 'unavailable'}")
        return 0
    check_modules_path()
    from check_state import CheckStore, CheckStateError
    unavailable = False
    try:
        results = CheckStore(profile_dir()).read("icmp" if options.ping_server else "vpn")
    except CheckStateError:
        check_warning("Last check results unavailable")
        if options.status_filter or options.summary:
            return 1
        unavailable = True
        results = {}
    rows = []
    labels = {"wireguard":"WireGuard","amneziawg":"AmneziaWG","composite":"Composite","proxy":"Proxy"}
    proxy_labels = {"vless":"VLESS","vmess":"VMess","trojan":"Trojan","shadowsocks":"Shadowsocks"}
    for name in targets:
        kind, source = entries[name]
        result = results.get(name)
        captured = None
        configuration_unavailable = kind is None
        status = "UNAVAILABLE" if unavailable else "UNCHECKED"
        stale_reason = None
        if result is not None:
            status = "STALE"
            if kind is None:
                stale_reason = "Current configuration unavailable"
            elif result["kind"] != kind:
                stale_reason = "Profile kind changed"
            elif not result["digest"]:
                stale_reason = "Original fingerprint unavailable"
            else:
                try:
                    captured = capture_profile(kind, source, entries)
                    if profile_digest(captured) == result["digest"]:
                        status = result["outcome"]
                    else:
                        stale_reason = "Configuration changed"
                except (ValueError,OSError,TypeError,KeyError,RecursionError):
                    stale_reason = "Current configuration unavailable"
                    configuration_unavailable = True
        if options.status_filter and status != options.status_filter:
            continue
        if output == "tsv":
            print(f"{name}\t{kind or 'unavailable'}")
            continue
        label = labels.get(kind, "Unavailable")
        if options.verbose and kind is not None and captured is None and not configuration_unavailable:
            try:
                captured = capture_profile(kind, source, entries)
            except (ValueError, OSError):
                configuration_unavailable = True
        if kind == "proxy":
            try:
                data = json.loads((captured or capture_bytes(source)).read_text())
                if isinstance(data,dict):
                    label = proxy_labels.get(data.get("type"),label)
            except (ValueError,OSError,TypeError,RecursionError):
                pass
        rows.append({"name":name,"type":label,"status":status,"result":result,"stale_reason":stale_reason,
                     "configuration_unavailable":configuration_unavailable})
    if output != "tsv":
        from list_display import render
        render(rows, options, sys.stdout, unavailable=unavailable, output=output)
    return 0


def stop_shared(name):
    name = profile_name(name.split("/"))
    path, _, _ = session_paths(name)
    try:
        conn, _ = connect_manager(path, purpose="control")
    except (OSError, ConnectionError):
        fail(f"No active shared tunnel for {name}")
    with conn:
        conn.settimeout(3)
        conn.sendall(b"stop\n")
        result = bytearray()
        while not result.endswith(b"\n") and len(result) < 2048:
            fragment = conn.recv(2048 - len(result))
            if not fragment:
                fail("Shared manager did not acknowledge stop")
            result.extend(fragment)
        if not result.endswith(b"\n"):
            fail("Oversize shared manager stop response")
        reply = json.loads(result)
        if not reply.get("ok"):
            fail(reply.get("error", "Unable to stop shared tunnel"))
    print(f"vpn-route: shared tunnel stop requested for {name}", file=sys.stderr)
    return 0


def show_status(mode=None):
    records = []
    if mode != "isolated":
        records.extend(shared_status())
    if mode != "shared":
        records.extend(isolated_status())
    records.sort(key=lambda item: (item["profile"], item["mode"], item["namespace"]))
    if not records:
        return 0
    columns = ("PROFILE", "MODE", "PROTOCOL", "NAMESPACE", "ENDPOINT")
    rows = [[item["profile"], item["mode"], item.get("protocol", item["kind"]), item["namespace"],
             item.get("endpoint_summary", f"{item['ip']}:{item['port']}")] for item in records]
    widths = [max(len(str(row[i])) for row in [columns, *rows]) for i in range(len(columns))]
    for row in [columns, *rows]:
        print("  ".join(str(value).ljust(widths[index]) for index, value in enumerate(row)).rstrip())
    return 0


# CLI commands and descriptions are shared by --help and the shell completers.
COMMANDS = {
    "subscription": "Manage HTTPS proxy subscriptions (manual synchronization)",
    "run": "Launch an application in a VPN namespace (shared by default)",
    "list": "List WireGuard, AmneziaWG, sing-box and composite profiles",
    "status": "Show active shared and isolated VPN namespaces",
    "check": "Check VPN profiles or recursively check a directory group",
    "stop": "Stop an idle shared namespace for a profile",
    "gc": "Remove stale vpn-route host firewall rules",
}
RUN_ALIASES = {"-s":"--shared","-i":"--isolated","-n":"--nss-isolate","-I":"--no-nss-isolate"}

RUN_OPTIONS = {
    "--shared": "Reuse a namespace for this profile (default)",
    "--isolated": "Create a separate, per-application namespace",
    "--nss-isolate": "Isolate application NSS from host nscd (all profile types)",
    "--no-nss-isolate": "Disable application NSS isolation (composite defaults to enabled)",
    "--tty": "Compatibility flag; terminal is always inherited",
    "--no-tty": "Compatibility flag; terminal is always inherited",
}


def help_parser(command=None):
    if command == "subscription":
        return subscription_module().parser()
    if command is None:
        parser = argparse.ArgumentParser(
            prog="vpn-route",
            description="Run applications in shared or isolated vopono network namespaces, "
                        "using WireGuard, AmneziaWG, sing-box or declarative composite VPN profiles.",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=(
                "Commands:\n"
                + "".join(f"  {name:<10} {description}\n" for name, description in COMMANDS.items())
                + "\n"
                "Examples:\n"
                "  vpn-route list\n"
                "  vpn-route run work-vpn -- zsh\n"
                "  vpn-route run --isolated personal-vpn -- firefox --no-remote\n"
                "  vpn-route run work-vpn -- npm run dev\n"
                "  vpn-route run provider eu -- firefox\n"
                "  vpn-route run awg europe -- firefox\n"
                "  vpn-route provider eu -- firefox\n"
                "  vpn-route status\n"
                "  vpn-route check work-vpn\n"
                "  vpn-route check --ping-server work-vpn\n"
                "  vpn-route check --group xeovo\n"
                "  vpn-route stop work-vpn\n\n"
                "You can omit 'run' for compatibility: vpn-route work-vpn -- zsh.\n"
                "Use 'vpn-route COMMAND --help' for command-specific help.\n"
                "Nested folders are supported under wireguard/, amneziawg/, proxy/ and routes/.\n"
                "Example: proxy/provider/eu.json -> provider eu.\n"
                "Profile files: $VPN_ROUTE_PROFILE_DIR/{wireguard,amneziawg,proxy,routes}/**/*"
            ),
        )
        return parser
    if command == "run":
        parser = argparse.ArgumentParser(
            prog="vpn-route run",
            description="Run an application with direct stdin/stdout/stderr inside a VPN namespace.",
            usage="vpn-route run [OPTIONS] [GROUP ...] PROFILE [--] COMMAND [ARG ...]",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=(
                "The shared namespace is reused for independent applications of the same profile.\n"
                "Profile names follow their directory structure under wireguard/, amneziawg/, proxy/ or routes/.\n"
                "For example, proxy/provider/eu.json is 'provider eu'.\n"
                "Ungrouped profiles keep their existing single-word names.\n"
                "Only options before the profile are vpn-route options. Everything after the\n"
                "profile (and optional '--') is passed unchanged to the application.\n"
                "When a flat profile and a nested group share a name, use '--' after the\n"
                "flat profile to disambiguate its application name.\n\n"
                "Examples:\n"
                "  vpn-route run work-vpn zsh\n"
                "  vpn-route run --isolated work-vpn -- bash -l\n"
                "  vpn-route run --nss-isolate work-vpn -- firefox\n"
                "  vpn-route run provider eu -- firefox\n"
                "  vpn-route provider eu firefox\n\n"
                "Related environment variables:\n"
                "  VPN_ROUTE_SHARED_IDLE_SECONDS   Shared idle timeout (default: 30)\n"
                "  VPN_ROUTE_PROBE_URL             Optional VPN health check URL\n"
                "  VPN_ROUTE_DEBUG_TIMING          Set to 1 to print runtime stage timings\n"
                "  VPN_ROUTE_LOG_LEVEL             sing-box logging level"
            ),
        )
        for option, description in RUN_OPTIONS.items():
            flags = [short for short, long in RUN_ALIASES.items() if long == option]
            parser.add_argument(*flags, option, action="store_true", help=description)
        parser.add_argument("profile", metavar="[GROUP ...] PROFILE",
                            help="Profile path under wireguard/, amneziawg/, proxy/ or routes/")
        parser.add_argument("application", metavar="COMMAND [ARG ...]", nargs=argparse.REMAINDER,
                            help="Executable and its arguments (optionally after --)")
        return parser
    if command == "check":
        parser = argparse.ArgumentParser(
            prog="vpn-route check", description=COMMANDS[command],
            usage="vpn-route check [OPTIONS] ([GROUP ...] PROFILE | GROUP | --target PATH [--target PATH ...])",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=("Default: issue an HTTPS GET through a temporary isolated VPN namespace; "
                    "HTTP 2xx/3xx after redirects passes, 4xx/5xx or connection failures fail.\n"
                    "--shared reuses or creates a shared session and participates in its idle timer.\n"
                    "A directory group checks all descendant profiles (including nested folders) in name order.\n"
                    "An exact profile name takes precedence; --group selects the directory on collision.\n"
                    "Repeat --target PATH to check an ordered union of profiles/groups; do not mix with positional paths.\n"
                    "Group and multiple-target checks continue after failures and return success only if every member passes.\n"
                    "Check results are saved unless --no-save is supplied.\n"
                    "Colors default to auto (terminal only); NO_COLOR disables automatic color.\n"
                    "--ping-server instead sends an ICMP request to each endpoint from the host, "
                    "which is NOT proof of VPN connectivity and may be blocked by the server.\n\n"
                    "Examples:\n"
                    "  vpn-route check wrk-split-proxy\n"
                    "  vpn-route check --shared --url https://example.com/ wrk\n"
                    "  vpn-route check --ping-server xeovo uk\n"
                    "  vpn-route check xeovo                  # all profiles under xeovo/\n"
                    "  vpn-route check --group --ping-server xeovo\n"
                    "  vpn-route check --target xeovo/uk --target wrk"))
        parser.add_argument("-u", "--url", default=None,
                            help="HTTP(S) URL to GET through VPN (default: https://example.com/)")
        parser.add_argument("-t", "--timeout", "--t", type=int, default=10,
                            help="Timeout in seconds, 1–60 (default: 10)")
        parser.add_argument("-s", "--shared", action="store_true",
                            help="Reuse/create a shared tunnel instead of temporary isolated one")
        parser.add_argument("-p", "--ping-server", action="store_true",
                            help="Ping endpoint IP(s) from the host, without starting a tunnel")
        parser.add_argument("-g", "--group", action="store_true",
                            help="Recursively check every profile under a directory, even when a flat profile shares its name")
        parser.add_argument("-c", "--color", choices=("auto", "always", "never"), default="auto",
                            help="Color result lines and summary (default: auto; terminal only)")
        parser.add_argument("-C", "--no-color", dest="color", action="store_const", const="never",
                            help="Disable ANSI colors (equivalent to --color=never)")
        parser.add_argument("-o", "--output", choices=("auto","dashboard","plain"), default="auto")
        parser.add_argument("-v", "--verbose", action="store_true", help="Show technical diagnostics in plain output")
        parser.add_argument("-N", "--no-save", action="store_true", help="Check without accessing saved results")
        parser.add_argument("--target", action="append", metavar="PATH",
                            help="Repeatable slash-qualified profile or group path; no positional path")
        parser.add_argument("profile", nargs="*", metavar="PROFILE",
                            help="Profile or directory group (path parts can be separated by spaces)")
        return parser
    parser = argparse.ArgumentParser(prog=f"vpn-route {command}", description=COMMANDS[command],
                                     usage=("vpn-route stop [GROUP ...] PROFILE" if command == "stop" else None))
    if command == "list":
        parser.add_argument("profile", nargs="*", metavar="PROFILE")
        parser.add_argument("-g", "--group", action="store_true")
        filters = parser.add_mutually_exclusive_group()
        for short, flag, status in (("-P","--passed","PASS"),("-F","--failed","FAIL"),("-U","--unchecked","UNCHECKED"),("-T","--stale","STALE")):
            filters.add_argument(short, flag, dest="status_filter", action="store_const", const=status)
        parser.add_argument("-p", "--ping-server", action="store_true")
        parser.add_argument("-S", "--summary", action="store_true")
        parser.add_argument("-v", "--verbose", action="store_true")
        parser.add_argument("-o", "--output", choices=("auto","table","plain","tsv"), default="auto")
        parser.add_argument("-c", "--color", choices=("auto","always","never"), default="auto")
        parser.add_argument("-C", "--no-color", dest="color", action="store_const", const="never")
    if command == "status":
        modes = parser.add_mutually_exclusive_group()
        modes.add_argument("-s", "--shared", action="store_true", help="Show only shared sessions")
        modes.add_argument("-i", "--isolated", action="store_true", help="Show only isolated sessions")
        parser.epilog = ("Shows active vpn-route sessions. Orphaned isolated entries are "
                         "filtered and removed automatically. No sudo is required.")
    if command == "stop":
        parser.add_argument("profile", metavar="[GROUP ...] PROFILE",
                            help="Profile with an idle shared namespace")
    if command == "gc":
        parser.epilog = "Uses the configured limited NOPASSWD root helper."
    return parser


def profile_children(entries, prefix):
    """Immediate children of a profile group, with group/profile descriptions."""
    found = {}
    for name, (kind, _) in entries.items():
        parts = name.split("/")
        if parts[:len(prefix)] != prefix or len(parts) <= len(prefix):
            continue
        child = parts[len(prefix)]
        description = "Group" if len(parts) > len(prefix) + 1 else (
            {"wireguard": "WireGuard", "amneziawg": "AmneziaWG", "proxy": "sing-box", "composite": "Composite VPN", None: "Configuration unavailable"}[kind])
        if child not in found:
            found[child] = description
        elif found[child] != description:
            found[child] = "Group / profile"
    return [("word", name, description) for name, description in sorted(found.items())]


def completion_profile_position(tokens, entries, for_stop=False):
    """Completion context after consuming words before the cursor.

    A group may contain subgroups/profiles, and a flat profile may coexist
    with a same-named group. In the latter case offer both choices.
    """
    if "--" in tokens:
        before, after = tokens[:tokens.index("--")], tokens[tokens.index("--") + 1:]
        key = "/".join(before)
        if key in entries:
            return [] if for_stop else [("program" if not after else "argument", "", "Application")]
        return []
    # Prefer a complete nested profile over a shorter existing flat profile.
    key = "/".join(tokens)
    prefix = key.split("/") if key else []
    children = profile_children(entries, prefix)
    if children:
        if not for_stop and key in entries:
            return children + [("program", "", "Executable")]
        return children
    if key in entries:
        return [] if for_stop else [("program", "", "Executable in PATH or executable file")]
    # The remaining words are arguments to a command after a known profile.
    for index in range(len(tokens) - 1, 0, -1):
        if "/".join(tokens[:index]) in entries:
            return [] if for_stop else [("argument", "", "Application argument")]
    return []


def completion_options(words, actions):
    """Inspect already entered argparse option tokens for completion only.

    Use the parser's own action identities (aliases share one action).
    Handle attached values and boolean short clusters without reparsing
    application argv or invoking argparse error/help side effects.
    """
    remaining, used, pending, ended = [], set(), None, False
    for token in words:
        if pending is not None:
            pending = None
            continue
        if ended:
            remaining.append(token)
            continue
        if token == "--":
            ended = True
            continue
        if token.startswith("--"):
            flag, sep, value = token.partition("=")
            action = actions.get(flag)
            if action is None:
                matches = [a for f,a in actions.items() if f.startswith("--") and f.startswith(flag)]
                if len(matches) == 1:
                    action = matches[0]
            if action is None:
                remaining.append(token)
                continue
            used.add(action)
            if action.nargs != 0 and not sep:
                pending = action
        elif token.startswith("-") and len(token) > 1:
            for index in range(1,len(token)):
                action = actions.get("-"+token[index])
                if action is None:
                    remaining.append(token)
                    break
                used.add(action)
                if action.nargs != 0:
                    if index == len(token)-1:
                        pending = action
                    break
        else:
            remaining.append(token)
    return remaining, used, pending, ended


def completion_suggestions(previous_words):
    """Return (kind, token, description), using no DNS/sudo/network actions."""
    if previous_words and previous_words[0] == "subscription":
        module = subscription_module()
        return module.completion(module.SubscriptionStore(profile_dir()), previous_words[1:])
    suggest_commands = [("word", key, description) for key, description in COMMANDS.items()]
    suggest_help = [("word", token, "Show help") for token in ("-h", "--help", "help")]
    try:
        entries = profiles()
    except (ValueError, OSError, KeyError):
        entries = {}
    if not previous_words:
        return suggest_commands + profile_children(entries, []) + suggest_help + [("word", short, RUN_OPTIONS[long]) for short,long in RUN_ALIASES.items()] + [("word", key, desc) for key,desc in RUN_OPTIONS.items()]
    command, *rest = previous_words
    if command == "help":
        return suggest_commands
    if command == "stop":
        return completion_profile_position(rest, entries, for_stop=True) + ([] if rest else [("word", flag, "Show help") for flag in ("-h","--help")])
    if command in ("check","list","status"):
        parser = help_parser(command)
        actions = parser._option_string_actions
        remaining, used, pending, ended = completion_options(rest, actions)
        target_action = actions.get("--target") if command == "check" else None
        if pending is not None:
            if target_action is not None and pending is target_action:
                if remaining:
                    return []
                # Explicit values are complete logical paths, not separate
                # positional components; include recursive directory groups.
                choices = {}
                groups_only = actions.get("--group") in used
                for name in entries:
                    parts = name.split("/")
                    for index in range(1, len(parts) + (0 if groups_only else 1)):
                        key = "/".join(parts[:index])
                        choices[key] = "Profile or group"
                return [("word", key, choices[key]) for key in sorted(choices)]
            if pending.choices is not None:
                return [("word", value, "Option value") for value in pending.choices]
            return [("argument", "", "Option value")]
        if command == "status":
            if remaining or ended:
                return []
            return [("word", flag, "Status option") for flag, action in actions.items() if action not in used]
        explicit = target_action is not None and target_action in used
        return ([] if explicit else completion_profile_position(remaining, entries, for_stop=True)) + (
            [] if ended else [("word", flag, "Command option") for flag, action in actions.items()
                              if (action not in used or action is target_action)
                              and not (remaining and action is target_action)])
    if command == "gc":
        return [] if rest else [("word", flag, "Show help") for flag in ("-h","--help")]
    if command in ("-h", "--help"):
        return []
    tokens = rest if command == "run" else previous_words
    index = 0
    while index < len(tokens) and (tokens[index] in RUN_OPTIONS or tokens[index] in RUN_ALIASES):
        index += 1
    remaining = tokens[index:]
    result = completion_profile_position(remaining, entries)
    if not remaining:
        used = {RUN_ALIASES.get(token, token) for token in tokens[:index]}
        return result + [("word", key, description) for key, description in RUN_OPTIONS.items() if key not in used] + [("word", short, RUN_OPTIONS[long]) for short,long in RUN_ALIASES.items() if long not in used] + [("word", flag, "Show run help") for flag in ("-h","--help")]
    return result


def write_completion(previous_words):
    # Private interface consumed by zsh/bash completion scripts. All returned
    # profile names are validated by profiles(), and fields are tab-separated.
    for kind, value, description in completion_suggestions(previous_words):
        print(f"{kind}\t{value}\t{description}")
    return 0


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        help_parser().print_help()
        return 0
    if args[0] == "__complete":
        return write_completion(args[1:])
    if args[0] == "help":
        if len(args) == 1:
            help_parser().print_help()
        elif len(args) == 2 and args[1] in COMMANDS:
            help_parser(args[1]).print_help()
        else:
            fail("Usage: vpn-route help [run|list|status|check|stop|gc|subscription]")
        return 0
    if args[0] == "_manager":
        if len(args) not in (3, 4):
            fail("Invalid manager invocation")
        # Only the detached manager owns this signal handler. SIGTERM unwinds
        # existing context managers rather than killing a live namespace owner.
        def cancel_manager(_signum, _frame):
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            raise SystemExit(143)
        previous = signal.signal(signal.SIGTERM, cancel_manager)
        try:
            return manager_main(args[1], args[2], *args[3:])
        finally:
            signal.signal(signal.SIGTERM, previous)
    command = args[0]
    if command == "subscription":
        return subscription_module().main(args[1:], profile_dir(),
                                          lambda: set(manual_profiles(allow_duplicates=True)),
                                          proxy_contract_module())
    if command == "run" or command in RUN_OPTIONS or command in RUN_ALIASES:
        # Help is only recognized in the run-option section, i.e. before
        # PROFILE. `vpn-route run example -- curl --help` must reach curl.
        for token in (args[1:] if command == "run" else args):
            if token in RUN_OPTIONS or token in RUN_ALIASES:
                continue
            if token in ("-h", "--help"):
                help_parser("run").print_help()
                return 0
            break
    if command in ("list", "status", "check", "stop", "gc"):
        if len(args) == 2 and args[1] in ("-h", "--help"):
            help_parser(command).print_help()
            return 0
        if command == "list":
            return list_profiles(args[1:])
        if command == "status":
            parsed = help_parser("status").parse_args(args[1:])
            return show_status("shared" if parsed.shared else "isolated" if parsed.isolated else None)
        if command == "check":
            return check_vpn(args[1:])
        if command == "stop":
            if len(args) < 2:
                fail("Usage: vpn-route stop [GROUP ...] PROFILE")
            return stop_shared(profile_name(args[1:]))
        if len(args) != 1:
            fail("gc takes no arguments (see vpn-route gc --help)")
        return subprocess.call(["/run/wrappers/bin/sudo", "-n", os.environ["VPN_ROUTE_PRIVILEGED_BIN"], "--gc"])
    return run(args[1:] if command == "run" else args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        print(f"vpn-route: {exc}", file=sys.stderr)
        sys.exit(1)
