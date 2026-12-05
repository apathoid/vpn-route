"""Bounded local URI decoding for subscription profiles.

Only source fields are emitted. Routing, inbounds, DNS, paths, dial overrides
and plugins are never imported. No networking or external process invocation.
Native schema validation and privileged validation are separate requirements.
"""
import base64
import binascii
import ipaddress
import json
import re
from urllib.parse import parse_qsl, unquote, urlsplit
import uuid

MAX_PAYLOAD = 8 * 1024 * 1024
MAX_ENTRY = 64 * 1024
MAX_ENTRIES = 4096
SUPPORTED = {"vless", "vmess", "trojan", "ss"}
KNOWN_UNSUPPORTED = {"hysteria", "hysteria2", "hy2", "tuic", "ssr", "socks", "socks5", "wireguard", "anytls"}


class ConversionError(ValueError):
    pass


def _error():
    raise ConversionError("Malformed or unsupported proxy entry")


def _text(value, *, empty=False):
    if (not isinstance(value, str) or (not value and not empty)
            or len(value) > MAX_ENTRY
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        _error()
    return value


def _unquote(value):
    if re.search(r"%(?![0-9a-fA-F]{2})", value):
        _error()
    return _text(unquote(value, encoding="utf-8", errors="strict"), empty=True)


def _b64(value, limit=MAX_ENTRY):
    data = value.encode("ascii") if isinstance(value, str) else value
    if len(data) > limit * 2 or not re.fullmatch(rb"[A-Za-z0-9+/_-]+={0,2}", data):
        _error()
    if (b"+" in data or b"/" in data) and (b"-" in data or b"_" in data):
        _error()
    if b"=" in data and len(data) % 4:
        _error()
    decoded = base64.b64decode(data + b"=" * (-len(data) % 4), altchars=b"-_", validate=True)
    if len(decoded) > limit:
        _error()
    return decoded


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _error()
        result[key] = value
    return result


def _json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                      parse_constant=lambda _value: _error())


def _endpoint(host, port):
    _text(host)
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", host):
        _error()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if ip.version != 4 or ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local:
            _error()
    if type(port) is not int:
        if not isinstance(port, str) or not re.fullmatch(r"[0-9]{1,5}", port):
            _error()
        port = int(port)
    if not 1 <= port <= 65535:
        _error()
    return {"server": host, "server_port": port}


def _uuid(value):
    return str(uuid.UUID(_text(value)))


def _params(query):
    if re.search(r"%(?![0-9a-fA-F]{2})", query):
        _error()
    pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True,
                      encoding="utf-8", errors="strict", max_num_fields=40)
    return _pairs([(_text(k), _text(v, empty=True)) for k, v in pairs])


def _bool_false(params, key):
    if params.pop(key, "0") not in ("0", "false", ""):
        _error()


def _tls(params, default, *, vless_share=False):
    security = params.pop("security", default)
    _bool_false(params, "allowInsecure")
    if security not in ("none", "tls", "reality"):
        _error()
    if security == "none":
        return None
    tls = {"enabled": True}
    if vless_share and "sni" in params and not params["sni"]:
        _error()
    sni = params.pop("sni", "")
    if sni:
        tls["server_name"] = sni
    alpn = params.pop("alpn", "")
    if alpn:
        values = alpn.split(",")
        if not all(values) or len(values) > 16:
            _error()
        tls["alpn"] = values
    # Xray share-link proposal: TLS default chrome; REALITY requires fp.
    if vless_share and (("fp" in params and not params["fp"]) or
                        (security == "reality" and "fp" not in params)):
        _error()
    fp = params.pop("fp", "chrome" if vless_share and security == "tls" else "")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    if security == "reality":
        key = params.pop("pbk", "")
        sid = params.pop("sid", "")
        if not fp or len(_b64(key)) != 32:
            _error()
        if len(sid) > 16 or len(sid) % 2 or not re.fullmatch(r"[0-9A-Fa-f]*", sid):
            _error()
        # SpiderX is Xray-specific fallback crawler behavior, not part of
        # successful REALITY authentication. sing-box does not reproduce it.
        params.pop("spx", "")
        # Do not silently drop requested additional certificate verification.
        if params.pop("pqv", ""):
            raise ConversionError("REALITY post-quantum verification (pqv) is not supported")
        tls["reality"] = {"enabled": True, "public_key": base64.urlsafe_b64encode(_b64(key)).decode("ascii").rstrip("="), "short_id": sid}
    return tls


def _transport(params, network):
    header = params.pop("headerType", "none")
    if header not in ("", "none"):
        _error()
    if network in ("tcp", "raw"):
        return None
    if network not in ("ws", "http", "h2", "grpc", "httpupgrade"):
        raise ConversionError("Unsupported proxy transport")
    transport = {"type": "http" if network == "h2" else network}
    if network == "grpc":
        if params.pop("mode", "gun") not in ("", "gun"):
            _error()
        service = params.pop("serviceName", "")
        if service:
            transport["service_name"] = service
    else:
        path = params.pop("path", "")
        if path:
            if not path.startswith("/"):
                _error()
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
                    _error()
    return transport


def _secure_uri(line, protocol):
    uri = urlsplit(line)
    if uri.scheme != protocol or uri.path not in ("", "/") or uri.netloc.count("@") != 1:
        _error()
    credential = _unquote(uri.netloc.rsplit("@", 1)[0])
    outbound = {"type": protocol, **_endpoint(uri.hostname, uri.port)}
    params = _params(uri.query)
    if protocol == "vless":
        outbound["uuid"] = _uuid(credential)
        if params.pop("encryption", "none") != "none":
            _error()
        flow = params.pop("flow", "")
        if flow:
            if flow != "xtls-rprx-vision":
                _error()
            outbound["flow"] = flow
        if "packetEncoding" in params:
            encoding = params.pop("packetEncoding")
            if encoding not in ("", "packetaddr", "xudp"):
                _error()
            outbound["packet_encoding"] = encoding
    else:
        outbound["password"] = _text(credential)
    tls = _tls(params, "tls" if protocol == "trojan" else "none", vless_share=protocol == "vless")
    if protocol == "trojan" and (not tls or "reality" in tls):
        _error()
    if outbound.get("flow") and not tls:
        _error()
    if tls:
        outbound["tls"] = tls
    transport = _transport(params, params.pop("type", "tcp"))
    if transport:
        if outbound.get("flow"):
            _error()
        outbound["transport"] = transport
    if params:
        _error()
    return _unquote(uri.fragment), outbound


def _vmess(line):
    payload, separator, fragment = line[8:].partition("#")
    obj = _json(_b64(payload))
    if (not isinstance(obj, dict)
            or set(obj) - {"v", "ps", "add", "port", "id", "aid", "scy", "net",
                           "type", "host", "path", "tls", "sni", "alpn", "fp"}
            or obj.get("v", "2") not in ("2", 2)):
        _error()
    for field in ("ps", "scy", "net", "type", "host", "path", "tls", "sni", "alpn", "fp"):
        if field in obj:
            _text(obj[field], empty=True)
    label = _text(obj.get("ps", ""), empty=True)
    if separator:
        alternative = _unquote(fragment)
        if label and alternative != label:
            _error()
        label = alternative
    outbound = {"type": "vmess", **_endpoint(obj["add"], obj["port"]),
                "uuid": _uuid(obj["id"])}
    aid = obj.get("aid", 0)
    if isinstance(aid, str) and re.fullmatch(r"[0-9]{1,5}", aid):
        aid = int(aid)
    if type(aid) is not int or not 0 <= aid <= 65535:
        _error()
    outbound["alter_id"] = aid
    security = obj.get("scy", "auto")
    if security not in ("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-ctr"):
        _error()
    outbound["security"] = security
    params = {k: _text(obj[k], empty=True) for k in ("sni", "alpn", "fp") if obj.get(k)}
    mode = obj.get("tls", "")
    if mode not in ("", "none", "tls"):
        _error()
    tls = _tls(params, "tls" if mode == "tls" else "none")
    if params:
        _error()
    if tls:
        outbound["tls"] = tls
    network = _text(obj.get("net", "tcp"))
    params = {"headerType": _text(obj.get("type", "none"), empty=True)}
    for key in ("host", "path"):
        if obj.get(key):
            params["serviceName" if key == "path" and network == "grpc" else key] = _text(obj[key])
    transport = _transport(params, network)
    if params:
        _error()
    if transport:
        outbound["transport"] = transport
    return label, outbound


def _shadowsocks(line):
    data, _, fragment = line[5:].partition("#")
    body, _, query = data.partition("?")
    if _params(query):
        _error()  # no plugin, plugin options or unknown extensions
    legacy = "@" not in body
    if legacy:
        body = _b64(body).decode("utf-8")
    if "@" not in body or (not legacy and body.count("@") != 1):
        _error()
    userinfo, address = body.rsplit("@", 1)
    if ":" not in userinfo:
        userinfo = _b64(_unquote(userinfo)).decode("utf-8")
        method, password = userinfo.split(":", 1)
    else:
        method, password = userinfo.split(":", 1)
        if not legacy:
            method, password = _unquote(method), _unquote(password)
    endpoint = urlsplit("ss://" + address)
    if endpoint.path not in ("", "/") or endpoint.query or endpoint.fragment or endpoint.username:
        _error()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", method) or method in ("none", "plain"):
        _error()
    return _unquote(fragment), {
        "type": "shadowsocks", **_endpoint(endpoint.hostname, endpoint.port),
        "method": method, "password": _text(password)}


def convert(payload):
    """Return ([(label, outbound), ...], unsupported_count), or fail atomically."""
    if not isinstance(payload, bytes) or len(payload) > MAX_PAYLOAD:
        raise ConversionError("Subscription payload too large or invalid")
    try:
        text = payload.decode("utf-8-sig").strip()
        if "://" not in text:
            compact = "".join(text.split())
            text = _b64(compact, MAX_PAYLOAD).decode("utf-8-sig")
        entries, unsupported = [], 0
        count = 0
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            count += 1
            if count > MAX_ENTRIES or len(line.encode("utf-8")) > MAX_ENTRY:
                _error()
            _text(line)
            scheme, marker, _ = line.partition("://")
            if not marker or not re.fullmatch(r"[a-z][a-z0-9+.-]*", scheme):
                _error()
            if scheme not in SUPPORTED:
                if scheme not in KNOWN_UNSUPPORTED:
                    raise ConversionError("Unknown proxy URI scheme")
                if not line.partition("://")[2].split("#", 1)[0]:
                    _error()
                unsupported += 1
                continue
            if scheme in ("vless", "trojan"):
                entry = _secure_uri(line, scheme)
            elif scheme == "vmess":
                entry = _vmess(line)
            else:
                entry = _shadowsocks(line)
            entries.append(entry)
        if not entries:
            raise ConversionError("No supported proxy entries")
        return entries, unsupported
    except (ValueError, KeyError, TypeError, UnicodeError, binascii.Error, RecursionError, AttributeError) as exc:
        if isinstance(exc, ConversionError):
            raise
        # Never include URI, password, UUID, JSON key/value or exception text.
        raise ConversionError("Malformed or unsupported proxy entry") from None
