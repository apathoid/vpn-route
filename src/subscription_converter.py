"""Bounded local URI decoding for subscription profiles.

Only source fields are emitted. Routing, inbounds, DNS, paths, dial overrides
and external plugins are never imported. No networking or external process invocation.
Native schema validation and privileged validation are separate requirements.
"""
import base64
import binascii
from collections import Counter
import ipaddress
import json
import re
from urllib.parse import parse_qsl, unquote, urlsplit
import uuid

from proxy_composite_contract import plugin_options, UnsupportedPlugin, PluginOptionError

MAX_PAYLOAD = 8 * 1024 * 1024
MAX_ENTRY = 64 * 1024
MAX_ENTRIES = 4096
SUPPORTED = {"vless", "vmess", "trojan", "ss"}
KNOWN_UNSUPPORTED = {"hysteria", "hysteria2", "hy2", "tuic", "ssr", "socks", "socks5", "wireguard", "anytls"}


class ConversionError(ValueError):
    pass


class UnsupportedEntry(ValueError):
    def __init__(self, reason, label, outbound, *, credentials=()):
        super().__init__(reason)
        self.identity = node_identity(label, outbound)
        self.outbound = outbound
        self.credentials = credentials


def node_identity(label, outbound):
    endpoint = (outbound["type"], outbound["server"], str(outbound["server_port"]))
    return (label, *endpoint) if label else endpoint


def _error(reason):
    raise ConversionError(reason)


def _text(value, *, empty=False):
    if (not isinstance(value, str) or (not value and not empty)
            or len(value) > MAX_ENTRY
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        _error("invalid text field")
    return value


def _unquote(value):
    if re.search(r"%(?![0-9a-fA-F]{2})", value):
        _error("invalid percent encoding")
    try:
        decoded = unquote(value, encoding="utf-8", errors="strict")
    except UnicodeError:
        _error("invalid percent encoding")
    return _text(decoded, empty=True)


def _decode_utf8(raw):
    try:
        return raw.decode("utf-8")
    except UnicodeError:
        _error("invalid UTF-8 encoding")


def _split_uri(value):
    try:
        return urlsplit(value)
    except ValueError:
        _error("invalid URI authority")


def _b64(value, limit=MAX_ENTRY):
    try:
        data = value.encode("ascii") if isinstance(value, str) else value
    except UnicodeError:
        _error("invalid Base64 encoding")
    if len(data) > limit * 2 or not re.fullmatch(rb"[A-Za-z0-9+/_-]+={0,2}", data):
        _error("invalid Base64 encoding")
    if (b"+" in data or b"/" in data) and (b"-" in data or b"_" in data):
        _error("invalid Base64 encoding")
    if b"=" in data and len(data) % 4:
        _error("invalid Base64 encoding")
    try:
        decoded = base64.b64decode(data + b"=" * (-len(data) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        _error("invalid Base64 encoding")
    if len(decoded) > limit:
        _error("invalid Base64 encoding")
    return decoded


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _error("duplicate parameter")
        result[key] = value
    return result


def _json(raw):
    try:
        return json.loads(_decode_utf8(raw), object_pairs_hook=_pairs,
                          parse_constant=lambda _value: _error("invalid JSON constant"))
    except ConversionError:
        raise
    except (ValueError, RecursionError):
        _error("invalid VMess JSON encoding")


def _endpoint(host, port):
    if not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", host):
        _error("invalid endpoint host")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if ip.version != 4 or ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local:
            _error("invalid endpoint host")
    if type(port) is not int:
        if not isinstance(port, str) or not re.fullmatch(r"[0-9]{1,5}", port):
            _error("invalid endpoint port")
        port = int(port)
    if not 1 <= port <= 65535:
        _error("invalid endpoint port")
    return {"server": host, "server_port": port}


def _uuid(value):
    try:
        return str(uuid.UUID(_text(value)))
    except (ValueError, AttributeError, TypeError):
        _error("invalid UUID")


def _uri_endpoint(uri):
    try:
        port = uri.port
    except ValueError:
        _error("invalid endpoint port")
    return _endpoint(uri.hostname, port)


def _params(query):
    if re.search(r"%(?![0-9a-fA-F]{2})", query):
        _error("invalid parameter encoding")
    try:
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True,
                          encoding="utf-8", errors="strict", max_num_fields=40)
    except (ValueError, UnicodeError):
        _error("invalid query parameters")
    return _pairs([(_text(k), _text(v, empty=True)) for k, v in pairs])


def _bool_false(params, key):
    if params.pop(key, "0") not in ("0", "false", ""):
        _error("forbidden insecure TLS verification")


def _tls(params, default, *, vless_share=False):
    security = params.pop("security", default)
    _bool_false(params, "allowInsecure")
    if security not in ("none", "tls", "reality"):
        _error("unsupported TLS security mode")
    if security == "none":
        return None
    tls = {"enabled": True}
    if vless_share and "sni" in params and not params["sni"]:
        _error("invalid TLS server name")
    sni = params.pop("sni", "")
    if sni:
        tls["server_name"] = sni
    alpn = params.pop("alpn", "")
    if alpn:
        values = alpn.split(",")
        if not all(values) or len(values) > 16:
            _error("invalid ALPN configuration")
        tls["alpn"] = values
    # Xray share-link proposal: TLS default chrome; REALITY requires fp.
    if vless_share and (("fp" in params and not params["fp"]) or
                        (security == "reality" and "fp" not in params)):
        _error("missing TLS fingerprint")
    fp = params.pop("fp", "chrome" if vless_share and security == "tls" else "")
    if fp and fp not in {"chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle",
                         "chrome_pq", "chrome_pq_psk", "chrome", "firefox", "edge",
                         "safari", "360", "qq", "ios", "android", "random", "randomized"}:
        _error("invalid TLS fingerprint")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    if security == "reality":
        key = params.pop("pbk", "")
        sid = params.pop("sid", "")
        if not fp:
            _error("missing REALITY fingerprint")
        try:
            if len(_b64(key)) != 32:
                _error("invalid REALITY public key")
        except (ValueError, UnicodeError, binascii.Error):
            _error("invalid REALITY public key")
        if len(sid) > 16 or len(sid) % 2 or not re.fullmatch(r"[0-9A-Fa-f]*", sid):
            _error("invalid REALITY short ID")
        # SpiderX is Xray-specific fallback crawler behavior, not part of
        # successful REALITY authentication. sing-box does not reproduce it.
        params.pop("spx", "")
        # Do not silently drop requested additional certificate verification.
        if params.pop("pqv", ""):
            raise ConversionError("REALITY post-quantum verification (pqv) is not supported")
        tls["reality"] = {"enabled": True, "public_key": base64.urlsafe_b64encode(_b64(key)).decode("ascii").rstrip("="), "short_id": sid}
    return tls


def _transport(params, network, label, outbound):
    header = params.pop("headerType", "none")
    if header not in ("", "none"):
        _error("invalid transport options")
    if network in ("tcp", "raw"):
        return None
    if network not in ("ws", "http", "h2", "grpc", "httpupgrade"):
        # Recognize only a bounded subset of known unsupported transport
        # envelopes. Unknown options/security combinations remain fatal.
        if network == "xhttp":
            path, host, mode = params.pop("path", ""), params.pop("host", ""), params.pop("mode", "auto")
            if (path and not path.startswith("/")) or mode not in ("auto","packet-up","stream-up","stream-one"):
                _error("invalid transport options")
            if host and not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", host):
                _error("invalid transport options")
        if network in ("xhttp", "quic", "kcp") and not params and not outbound.get("flow"):
            raise UnsupportedEntry("unsupported transport", label, outbound)
        _error("unsupported or invalid transport options")
    transport = {"type": "http" if network == "h2" else network}
    if network == "grpc":
        if params.pop("mode", "gun") not in ("", "gun"):
            _error("invalid transport options")
        service = params.pop("serviceName", "")
        if service:
            transport["service_name"] = service
    else:
        path = params.pop("path", "")
        if path:
            if not path.startswith("/"):
                _error("invalid transport options")
            transport["path"] = path
        host = params.pop("host", "")
        if host:
            if network == "ws":
                transport["headers"] = {"Host": host}
            elif network == "httpupgrade":
                transport["host"] = host
            else:
                transport["host"] = host.split(",")
                if not all(transport["host"]):
                    _error("invalid transport options")
    return transport


def _secure_uri(line, protocol):
    uri = _split_uri(line)
    if uri.scheme != protocol:
        _error("invalid URI scheme")
    if uri.netloc.count("@") != 1:
        _error("invalid URI authority")
    credential = _unquote(uri.netloc.rsplit("@", 1)[0])
    label = _unquote(uri.fragment)
    outbound = {"type": protocol, **_uri_endpoint(uri)}
    params = _params(uri.query)
    if uri.path not in ("", "/"):
        if params.get("type") != "ws":
            _error("unexpected URI path for transport")
        if not params.get("path"):
            _error("WebSocket query path is required")
        if _unquote(uri.path) != params["path"]:
            _error("conflicting WebSocket paths")
    if protocol == "vless":
        outbound["uuid"] = _uuid(credential)
        if params.pop("encryption", "none") != "none":
            _error("unsupported VLESS encryption")
        flow = params.pop("flow", "")
        if flow:
            if flow != "xtls-rprx-vision":
                _error("unsupported VLESS flow")
            outbound["flow"] = flow
        if "packetEncoding" in params:
            encoding = params.pop("packetEncoding")
            if encoding not in ("", "packetaddr", "xudp"):
                _error("unsupported packet encoding")
            outbound["packet_encoding"] = encoding
    else:
        if not credential:
            _error("missing credential")
        outbound["password"] = _text(credential)
    tls = _tls(params, "tls" if protocol == "trojan" else "none", vless_share=protocol == "vless")
    if protocol == "trojan" and (not tls or "reality" in tls):
        _error("Trojan requires TLS security")
    if outbound.get("flow") and not tls:
        _error("Vision requires TLS or REALITY")
    if tls:
        outbound["tls"] = tls
    transport = _transport(params, params.pop("type", "tcp"), label, outbound)
    if transport:
        if outbound.get("flow"):
            _error("Vision requires a compatible transport")
        outbound["transport"] = transport
    if params:
        _error("unrecognized parameters")
    return label, outbound


def _vmess(line):
    payload, separator, fragment = line[8:].partition("#")
    obj = _json(_b64(payload))
    if not isinstance(obj, dict) or not {"add", "port", "id"} <= obj.keys():
        _error("invalid VMess JSON structure")
    if set(obj) - {"v", "ps", "add", "port", "id", "aid", "scy", "net",
                   "type", "host", "path", "tls", "sni", "alpn", "fp"}:
        _error("unrecognized VMess parameters")
    if obj.get("v", "2") not in ("2", 2):
        _error("unsupported VMess share-link version")
    for field in ("ps", "scy", "net", "type", "host", "path", "tls", "sni", "alpn", "fp"):
        if field in obj:
            _text(obj[field], empty=True)
    label = _text(obj.get("ps", ""), empty=True)
    if separator:
        alternative = _unquote(fragment)
        if label and alternative != label:
            _error("conflicting VMess labels")
        label = alternative
    outbound = {"type": "vmess", **_endpoint(obj["add"], obj["port"]),
                "uuid": _uuid(obj["id"])}
    aid = obj.get("aid", 0)
    if isinstance(aid, str) and re.fullmatch(r"[0-9]{1,5}", aid):
        aid = int(aid)
    if type(aid) is not int or not 0 <= aid <= 65535:
        _error("invalid VMess alter ID")
    outbound["alter_id"] = aid
    security = obj.get("scy", "auto")
    if security not in ("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-ctr"):
        _error("unsupported VMess encryption")
    outbound["security"] = security
    params = {k: _text(obj[k], empty=True) for k in ("sni", "alpn", "fp") if obj.get(k)}
    mode = obj.get("tls", "")
    if mode not in ("", "none", "tls"):
        _error("unsupported VMess TLS mode")
    tls = _tls(params, "tls" if mode == "tls" else "none")
    if params:
        _error("unexpected VMess TLS options")
    if tls:
        outbound["tls"] = tls
    network = _text(obj.get("net", "tcp"))
    params = {"headerType": _text(obj.get("type", "none"), empty=True)}
    for key in ("host", "path"):
        if obj.get(key):
            params["serviceName" if key == "path" and network == "grpc" else key] = _text(obj[key])
    transport = _transport(params, network, label, outbound)
    if params:
        _error("unrecognized parameters")
    if transport:
        outbound["transport"] = transport
    return label, outbound


def _shadowsocks(line):
    data, _, fragment = line[5:].partition("#")
    body, _, query = data.partition("?")
    params = _params(query)
    legacy = "@" not in body
    if set(params) - {"plugin"} or (legacy and params):
        _error("unrecognized Shadowsocks parameters")
    if legacy:
        body = _decode_utf8(_b64(body))
    if "@" not in body or (not legacy and body.count("@") != 1):
        _error("invalid Shadowsocks authority")
    userinfo, address = body.rsplit("@", 1)
    if ":" not in userinfo:
        userinfo = _decode_utf8(_b64(_unquote(userinfo)))
        if ":" not in userinfo:
            _error("invalid Shadowsocks userinfo")
        method, password = userinfo.split(":", 1)
    else:
        method, password = userinfo.split(":", 1)
        if not legacy:
            method, password = _unquote(method), _unquote(password)
    endpoint = _split_uri("ss://" + address)
    if endpoint.path not in ("", "/") or endpoint.query or endpoint.fragment or endpoint.username is not None:
        _error("invalid Shadowsocks endpoint URI")
    # Exact pinned outbound option enumeration, excluding insecure none.
    if method not in {"aes-128-gcm","aes-192-gcm","aes-256-gcm","chacha20-ietf-poly1305",
                      "xchacha20-ietf-poly1305","2022-blake3-aes-128-gcm","2022-blake3-aes-256-gcm",
                      "2022-blake3-chacha20-poly1305","aes-128-ctr","aes-192-ctr","aes-256-ctr",
                      "aes-128-cfb","aes-192-cfb","aes-256-cfb","rc4-md5","chacha20-ietf","xchacha20"}:
        _error("invalid Shadowsocks method")
    if not password:
        _error("missing credential")
    label = _unquote(fragment)
    outbound = {"type": "shadowsocks", **_uri_endpoint(endpoint),
                "method": method, "password": _text(password)}
    if method.startswith("2022-"):
        if method == "2022-blake3-chacha20-poly1305" and ":" in password:
            _error("invalid Shadowsocks key")
        size = 16 if method == "2022-blake3-aes-128-gcm" else 32
        try:
            if any(len(base64.b64decode(key, validate=True)) != size for key in password.split(":")):
                _error("invalid Shadowsocks key")
        except (ValueError, binascii.Error):
            _error("invalid Shadowsocks key")
    if "plugin" in params:
        name, _, raw = params["plugin"].partition(";")
        if not name or (not raw and ";" in params["plugin"]):
            _error("invalid plugin options")
        try:
            canonical = plugin_options(name, raw, sip002=True)
        except UnsupportedPlugin as exc:
            raise UnsupportedEntry(str(exc), label, outbound, credentials=exc.credentials) from None
        except PluginOptionError as exc:
            raise ConversionError(str(exc)) from None
        outbound.update(plugin=name, plugin_opts=canonical, network="tcp")
    return label, outbound


def skipped_summary(skipped):
    reasons = Counter((item[0], item[1]) for item in skipped)
    if not reasons:
        return ""
    return "\nSkipped entries:\n" + "\n".join(
        f"  {protocol}: {reason} ({count})" for (protocol, reason), count in sorted(reasons.items()))


def convert(payload, *, skipped=None, indices=None):
    """Return entries and skip count; optionally collect transient safe context."""
    if not isinstance(payload, bytes) or len(payload) > MAX_PAYLOAD:
        raise ConversionError("Subscription payload too large or invalid")
    try:
        text = payload.decode("utf-8-sig").strip()
        if text and "://" not in text:
            text = _b64("".join(text.split()), MAX_PAYLOAD).decode("utf-8-sig")
    except (ValueError, UnicodeError, binascii.Error):
        raise ConversionError("Invalid subscription payload encoding") from None
    if not text.strip():
        raise ConversionError("Empty subscription payload")
    if skipped is None:
        skipped = []
    entries, unsupported, count = [], 0, 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        count += 1
        if count > MAX_ENTRIES:
            raise ConversionError("Subscription entry count limit exceeded")
        protocol = "unknown"
        try:
            if len(line.encode("utf-8")) > MAX_ENTRY:
                _error("entry size limit exceeded")
            _text(line)
            scheme, marker, body = line.partition("://")
            if not marker or not re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme):
                _error("invalid URI")
            if scheme in SUPPORTED | KNOWN_UNSUPPORTED:
                protocol = "shadowsocks" if scheme == "ss" else scheme
            if scheme not in SUPPORTED:
                if scheme not in KNOWN_UNSUPPORTED:
                    _error("unknown proxy URI scheme")
                if not body.split("#", 1)[0]:
                    _error("invalid URI envelope")
                unsupported += 1
                skipped.append((protocol, "unsupported protocol", None, None, count, ()))
                continue
            if scheme in ("vless", "trojan"):
                entry = _secure_uri(line, scheme)
            elif scheme == "vmess":
                entry = _vmess(line)
            else:
                entry = _shadowsocks(line)
            entries.append(entry)
            if indices is not None:
                indices.append(count)
        except UnsupportedEntry as exc:
            unsupported += 1
            skipped.append((protocol, str(exc), exc.identity, exc.outbound, count, exc.credentials))
        except ConversionError as exc:
            raise ConversionError(f"entry {count} ({protocol}): invalid: {exc}") from None
        except Exception:
            # Unknown exceptions are fatal, not an unsupported capability;
            # never expose exception text, traceback or input values.
            raise ConversionError(f"entry {count} ({protocol}): invalid URI or conversion failure") from None
    if not entries:
        raise ConversionError("No supported proxy entries" + skipped_summary(skipped))
    return entries, unsupported
