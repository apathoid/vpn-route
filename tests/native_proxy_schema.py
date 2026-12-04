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
