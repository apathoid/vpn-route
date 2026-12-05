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
# The real converter output for SpiderX share links must be byte-equivalent
# at the outbound contract, and pass the actual packaged native schema.
with_spiderx, skipped_spiderx = convert(feed.replace(b"#reality", b"&spx=%2Fsome-path#reality"))
assert (with_spiderx, skipped_spiderx) == (entries, skipped)
validate_profiles(with_spiderx, contract)
print("REALITY SpiderX URI conversion and packaged native schema PASS")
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

# R39: prove the manual payload-network matrix consists of real supported
# native configurations. This is schema validation, not DNS connectivity.
network_entries = []
for kind, auth in (("vless", {"uuid":uuid}), ("vmess", {"uuid":uuid,"security":"auto"}),
                   ("trojan", {"password":"synthetic-password","tls":{"enabled":True}}),
                   ("shadowsocks", {"method":"aes-256-gcm","password":"synthetic-password"})):
    for i, network in enumerate((None, [], "tcp", ["tcp"], "udp", ["udp"],
                                 ["tcp","udp"], ["udp","tcp"])):
        source = {"type":kind,"server":"example.invalid","server_port":443,**auth}
        if network is not None:
            source["network"] = network
        network_entries.append((f"{kind}-{i}",source))
network_entries.append(("quic-tcp-payload",{"type":"vmess","server":"example.invalid","server_port":443,
                         "uuid":uuid,"security":"auto","network":"tcp","tls":{"enabled":True},"transport":{"type":"quic"}}))
validate_profiles(network_entries,contract)
print("R39 native payload network matrix (33 configurations) PASS")

from urllib.parse import quote
plugin_entries=[]
for label, opts in (("ws","v2ray-plugin"),("wss","v2ray-plugin;tls;host=ws.example;path=/ws;mux=0"),("wss-default","v2ray-plugin;tls;")):
    uri="ss://aes-256-gcm:synthetic-password@example.invalid:443/?plugin="+quote(opts,safe="")+"#"+label
    plugin_entries.extend(convert(uri.encode())[0])
validate_profiles([entries[0]]+plugin_entries+entries[1:],contract)
for _, source in plugin_entries:
    outbound,ip,port,network=contract.prepare_outbound(source,lambda _:"192.0.2.1")
    assert network=="tcp" and outbound["network"]=="tcp"
    for index in (0,1):
        config,_,_=contract.tunnel_config(outbound,index)
        import tempfile
        import subprocess
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"plugin.json"
            path.write_bytes(contract.canonical_json(config))
            subprocess.run([os.environ["VPN_ROUTE_SINGBOX_BIN"],"check","-c",str(path)],
                           check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
print("Native built-in Shadowsocks websocket/TLS plugin batch and composite schema PASS")

# Verify batch and individual native checks agree; the malformed outbound is
# deliberately not route.final. box.New must still construct/reject it.
from unittest.mock import patch
valid = entries + plugin_entries + manual + additional + more_manual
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


# Verify all admitted inline TLS forms with synthetic, ephemeral key material.
import hashlib
from pathlib import Path
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    cert, private_key = root/"certificate.pem", root/"key.pem"
    subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
                    "-nodes","-subj","/CN=synthetic.invalid","-days","1",
                    "-keyout",str(private_key),"-out",str(cert)],
                   check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    public = subprocess.check_output(["openssl","x509","-in",str(cert),"-pubkey","-noout"])
    der = subprocess.check_output(["openssl","pkey","-pubin","-outform","DER"],input=public)
    pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
    source = {"type":"trojan","server":"example.invalid","server_port":443,
              "password":"synthetic-password"}
    for mode in ("string","list"):
        def inline(value):
            return value if mode=="string" else value.splitlines()
        tls_entries = [
            ("inline-cert",dict(source,tls={"enabled":True,"certificate":inline(cert.read_text())})),
            ("inline-pin",dict(source,tls={"enabled":True,
                              "certificate_public_key_sha256":pin if mode=="string" else [pin]})),
            ("inline-client",dict(source,tls={"enabled":True,
                              "client_certificate":inline(cert.read_text()),"client_key":inline(private_key.read_text())})),
        ]
        validate_profiles(tls_entries,contract)
        # Native check must reject a filename passed as inline PEM, not read it.
        for field in ("certificate","client_certificate","client_key"):
            invalid_tls={"enabled":True,field:str(cert)}
            if field=="client_certificate":
                invalid_tls["client_key"]=private_key.read_text()
            if field=="client_key":
                invalid_tls["client_certificate"]=cert.read_text()
            try:
                validate_profiles([("path-as-inline",dict(source,tls=invalid_tls))],contract)
            except sub.StateError:
                pass
            else:
                raise AssertionError("Native inline TLS field accepted a filename instead of PEM")
        for field in ("certificate_path","client_certificate_path","client_key_path"):
            try:
                contract.prepare_outbound(dict(source,tls={"enabled":True,field:str(cert)}),
                                          lambda _:"192.0.2.1")
            except ValueError:
                pass
            else:
                raise AssertionError("Privileged contract accepted a TLS filesystem reference")
print("Native inline certificate/pin/client certificate/key (string/list) and path rejection PASS")

# Native startup event format against the exact packaged binary, with no TUN,
# listeners or remote endpoint. This is not privileged or network acceptance.
import time
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    config = root/"startup.json"
    config.write_text(json.dumps({"log":{"level":"info","timestamp":True},
                                 "outbounds":[{"type":"direct","tag":"direct"}],
                                 "route":{"final":"direct"}}))
    source = (Path(os.environ["VPN_ROUTE_SUBSCRIPTION_MODULES"])/"privileged.sh").read_text()
    start = source.index("scan_proxy_start() {")
    end = source.index("\n}\n",start)+3
    function = source[start:end]
    proc = subprocess.Popen([os.environ["VPN_ROUTE_SINGBOX_BIN"],"--disable-color","run","-c",str(config)],
                            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    scanner = subprocess.Popen(["bash","-c",function+'\nscan_proxy_start "$1"',"scanner",str(root/"started")],
                               stdin=proc.stdout,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    proc.stdout.close()
    try:
        deadline = time.monotonic()+5
        while not (root/"started").is_file() and time.monotonic()<deadline and proc.poll() is None:
            time.sleep(.02)
        assert (root/"started").is_file() and proc.poll() is None, "Native Box.Start log event not recognized"
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        scanner.wait(timeout=5)
print("Native Box.Start completion event recognized (rootless direct config, no TUN) PASS")


# The composite reader must recognize the very same event from the packaged
# binary. No namespace/TUN or network setup is performed here either.
import threading
spec = importlib.util.spec_from_file_location("composite_event_reader",
    Path(os.environ["VPN_ROUTE_SUBSCRIPTION_MODULES"])/"composite_privileged.py")
priv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(priv)
with tempfile.TemporaryDirectory() as tmp:
    config = Path(tmp)/"startup.json"
    config.write_text(json.dumps({"log":{"level":"info","timestamp":True},
                                 "outbounds":[{"type":"direct","tag":"direct"}],
                                 "route":{"final":"direct"}}))
    proc = subprocess.Popen([os.environ["VPN_ROUTE_SINGBOX_BIN"],"--disable-color","run","-c",str(config)],
                            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    started = threading.Event()
    reader = threading.Thread(target=priv.scan_proxy_start,args=(proc.stdout,started),daemon=True)
    reader.start()
    try:
        assert started.wait(5) and proc.poll() is None, "Composite native Box.Start event not recognized"
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        reader.join(timeout=5)
        assert not reader.is_alive(), "Composite native output reader did not finish"
print("Composite native Box.Start completion event recognized (rootless direct config, no TUN) PASS")


# Exercise the existing whole synchronization path at the reported feed size.
# No networking: only fetch is substituted; validation and atomic store
# publication use production code and the real packaged binary.
import time
from subscription_state import _Writer

# Reproduce the observed old identity collision distribution with unique
# synthetic endpoints. 85 groups: 8 of size 5 and 77 of size 4 = 348.
from collections import Counter
from subscription_converter import node_identity
import subscription_state as state

large=[]
for kind, total, groups, larger in (("trojan",134,27,3),("shadowsocks",118,24,2),
                                   ("vless",95,19,2),("vmess",74,15,1)):
    labels=[f"{kind}-group-{g}" for g in range(groups) for _ in range(5 if g<larger else 4)]
    labels.extend(f"{kind}-single-{i}" for i in range(total-len(labels)))
    assert len(labels)==total
    for i,label in enumerate(labels):
        host=f"{kind}-{i}.example.invalid"
        if kind=="trojan":
            large.append(f"trojan://synthetic-password@{host}:443?security=tls#{label}")
        elif kind=="shadowsocks":
            opts=quote("v2ray-plugin;tls;host=ws.example;path=/ws;mux=0",safe="")
            query=f"/?plugin={opts}" if i%2 else ""
            large.append(f"ss://{ss}@{host}:443{query}#{label}")
        elif kind=="vless":
            if i<74:
                large.append(f"vless://{uuid}@{host}:443/ws?security=tls&type=ws&path=%2Fws#{label}")
            else:
                large.append(f"vless://{uuid}@{host}:443?security=reality&sni=example.invalid&fp=chrome&pbk={key}&sid=abcdef12&spx=%2F&flow=xtls-rprx-vision#{label}")
        else:
            obj=json.loads(base64.b64decode(vmess))
            obj.update(ps=label,add=host)
            large.append("vmess://"+base64.b64encode(json.dumps(obj).encode()).decode())
for i in range(33):
    large.append(f"hysteria2://synthetic@example.invalid:443#h-{i}")
payload=("\n".join(large)+"\n").encode()
assert len(large)==454
converted, skipped_count=convert(payload)
old_groups=Counter((label,outbound["type"]) for label,outbound in converted)
collisions={k:v for k,v in old_groups.items() if v>1}
assert len(converted)==421 and skipped_count==33
assert len(old_groups)==158 and len(collisions)==85 and sum(collisions.values())==348
assert Counter(k[1] for k in collisions)=={"trojan":27,"shadowsocks":24,"vless":19,"vmess":15}
identity_start=time.perf_counter()
identities={node_identity(label,outbound) for label,outbound in converted}
identity_time=time.perf_counter()-identity_start
assert len(identities)==421
metrics={}
native_run=sub.subprocess.run
native_calls=0

def count_native(*args, **kwargs):
    global native_calls
    native_calls+=1
    return native_run(*args, **kwargs)

def timed(name, fn):
    def wrapper(*args, **kwargs):
        start=time.perf_counter()
        try:
            return fn(*args, **kwargs)
        finally:
            metrics[name]=metrics.get(name,0)+time.perf_counter()-start
    return wrapper

with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,XDG_STATE_HOME=tmp+"/state"):
    store=sub.SubscriptionStore(tmp+"/profiles")
    with patch.object(sub,"fetch",return_value=payload), \
         patch.object(sub,"convert",timed("convert",sub.convert)), \
         patch.object(sub,"names_for",timed("names",sub.names_for)), \
         patch.object(state,"_validate",timed("state_validation",state._validate)), \
         patch.object(sub,"validate_profiles",timed("native_validation",sub.validate_profiles)), \
         patch.object(_Writer,"publish",timed("publish",_Writer.publish)), \
         patch.object(sub.subprocess,"run",side_effect=count_native):
        start=time.perf_counter()
        result=sub.synchronize(store,"fixture",lambda:set(),contract,add=True,
                               url="https://example.invalid/synthetic-token")
        total=time.perf_counter()-start
    assert "added=421 updated=0 unchanged=0 removed=0 unsupported=33" in result
    assert len(store.load("fixture")["profiles"])==421
    assert store.load("fixture")["version"]==2
    assert native_calls==7, native_calls
    before=store.load("fixture")["profiles"]
    with patch.object(sub,"fetch",return_value=b"\n".join(reversed(payload.replace(b":443/ws?security=tls&type=ws",b":443?security=tls&type=ws").splitlines()))), \
         patch.object(sub.subprocess,"run",side_effect=count_native):
        result=sub.synchronize(store,"fixture",lambda:set(),contract)
    assert "added=0 updated=0 unchanged=421 removed=0 unsupported=33" in result, result
    assert store.load("fixture")["profiles"]==before
    assert native_calls==14, native_calls
    print("R44-R49 equivalent 454 URI update: "+result.splitlines()[0])
    update_calls=native_calls-7
    native_calls-=update_calls  # report add measurement separately
print("R44-R49 mixed 454 URI benchmark: "
      f"convert={metrics['convert']:.4f}s native_validation={metrics['native_validation']:.4f}s "
      f"identities={identity_time:.4f}s names={metrics['names']:.4f}s state_validation={metrics['state_validation']:.4f}s "
      f"native_processes={native_calls} publish={metrics['publish']:.4f}s total={total:.4f}s")
