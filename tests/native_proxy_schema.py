"""Offline native schema check against the actual locked sing-box binary.

Invoked by the Nix check, not by normal rootless unittest discovery. All
credentials and endpoints are synthetic; sing-box check does not dial them.
"""
import base64
import importlib.util
import json
import os
import sys

sys.path.insert(0, os.environ["VPN_ROUTE_SUBSCRIPTION_MODULES"])
from subscription_converter import convert
import subscriptions as sub
from subscriptions import validate_profiles

spec = importlib.util.spec_from_file_location("proxy_contract", os.environ["VPN_ROUTE_PROXY_CONTRACT"])
contract = importlib.util.module_from_spec(spec)
spec.loader.exec_module(contract)
uuid = "11111111-1111-4111-8111-111111111111"
key = base64.urlsafe_b64encode(bytes(range(1, 33))).decode().rstrip("=")
vmess = base64.b64encode(json.dumps({"v":"2","ps":"vmess","add":"example.invalid",
    "port":"443","id":uuid,"aid":"0","scy":"auto","net":"ws","type":"none",
    "host":"example.invalid","path":"/ws","tls":"tls","sni":"example.invalid"}).encode()).decode()
ss = base64.urlsafe_b64encode(b"aes-128-gcm:synthetic-password").decode().rstrip("=")
feed = (
    f"vless://{uuid}@example.invalid:443?security=reality&sni=example.invalid&fp=chrome&pbk={key}&sid=abcdef12&flow=xtls-rprx-vision&type=tcp#reality\n"
    f"vmess://{vmess}\n"
    "trojan://synthetic-password@example.invalid:443?security=tls&type=grpc&serviceName=example#trojan\n"
    f"ss://{ss}@example.invalid:8388#ss\n"
).encode()
entries, skipped = convert(feed)
assert len(entries) == 4 and skipped == 0
validate_profiles(entries, contract)
print("Pinned native sing-box schema: VLESS REALITY/Vision, VMess WS/TLS, Trojan gRPC/TLS, Shadowsocks PASS")

# Verify native compatibility of previously valid manual options separately.
manual = [("manual-vmess", {"type":"vmess", "server":"example.invalid", "server_port":443,
    "uuid":uuid,"security":"auto","packet_encoding":"xudp",
    "tls":{"enabled":True,"min_version":"1.2","max_version":"1.3","alpn":"h2",
           "curve_preferences":["X25519"],"handshake_timeout":"5s"},
    "transport":{"type":"grpc","service_name":"example","permit_without_stream":True}}),
    ("manual-vless", {"type":"vless","server":"example.invalid","server_port":443,
     "uuid":uuid,"flow":"","packet_encoding":"","tls":{"enabled":True},
     "transport":{"type":"ws","path":"/","headers":{"X-Example":["a","b"]}}})]
validate_profiles(manual, contract)
# VLESS share-link TLS default and REALITY with implicit SNI/empty short ID.
additional, _ = convert((f"vless://{uuid}@example.invalid:443?security=tls&packetEncoding=#TLS\n"
    f"vless://{uuid}@example.invalid:443?security=reality&fp=chrome&pbk={key}&sid=&spx=&pqv=#REALITY").encode())
validate_profiles(additional, contract)
print("Manual VMess/VLESS packet encoding, TLS/transport and URI defaults PASS")

more_manual = [("manual-quic", {"type":"vmess","server":"example.invalid","server_port":443,
    "uuid":uuid,"security":"auto","network":["tcp","udp"],"tls":{"enabled":True},
    "transport":{"type":"quic"}}),
    ("manual-ss-uot", {"type":"shadowsocks","server":"example.invalid","server_port":8388,
     "method":"aes-128-gcm","password":"synthetic-password","udp_over_tcp":{"enabled":True,"version":2}}),
    ("manual-mux", {"type":"trojan","server":"example.invalid","server_port":443,
     "password":"synthetic-password","tls":{"enabled":True},
     "multiplex":{"enabled":True,"protocol":"smux","max_connections":1,"padding":True}})]
validate_profiles(more_manual, contract)
print("Manual QUIC UDP, native network list, Shadowsocks UDP-over-TCP and multiplex PASS")

# Verify batch and individual native checks agree; the malformed outbound is
# deliberately not route.final. box.New must still construct/reject it.
from unittest.mock import patch
valid = entries + manual + additional + more_manual
for maximum in (1, 64):
    with patch.object(sub, "MAX_SCHEMA_BATCH_PROFILES", maximum):
        validate_profiles(valid, contract)
        invalid = valid + [("invalid", {"type":"shadowsocks","server":"example.invalid",
                    "server_port":8388,"method":"invalid-synthetic-method","password":"synthetic-password"})]
        try:
            validate_profiles(invalid, contract)
        except sub.StateError as exc:
            assert "schema check" in str(exc) and "synthetic-password" not in str(exc)
        else:
            raise AssertionError("Native schema check skipped a non-final invalid outbound")
print("Native batch/individual schema equivalence and non-final invalid outbound rejection PASS")
