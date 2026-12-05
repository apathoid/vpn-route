import base64
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from subscription_converter import convert, ConversionError, node_identity

UUID = "00000000-0000-4000-8000-000000000001"
KEY = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
VLESS = ("vless://" + UUID + "@node.example:443?security=reality&type=tcp"
         "&sni=tls.example&fp=chrome&pbk=" + KEY + "&sid=0123&flow=xtls-rprx-vision"
         "&encryption=none#Germany%20REALITY")


class ConverterTests(unittest.TestCase):
    def test_endpoint_aware_identity_all_protocols(self):
        for kind in ("vless","vmess","trojan","shadowsocks"):
            source={"type":kind,"server":"a.example","server_port":443}
            self.assertEqual(node_identity("Node",source),("Node",kind,"a.example","443"))
            self.assertEqual(node_identity("",source),(kind,"a.example","443"))
            for changes in ({"uuid":"rotated"},{"password":"rotated"},{"tls":{"enabled":True}},{"transport":{"type":"ws","path":"/other"}}):
                self.assertEqual(node_identity("Node",dict(source,**changes)),node_identity("Node",source))
            for changes in ({"server":"b.example"},{"server_port":444},{"type":"other"}):
                self.assertNotEqual(node_identity("Node",dict(source,**changes)),node_identity("Node",source))
            self.assertNotEqual(node_identity("Other",source),node_identity("Node",source))

    def test_reality_vision_fields(self):
        entries, skipped = convert(VLESS.encode())
        self.assertEqual(skipped, 0)
        self.assertEqual(entries, [("Germany REALITY", {
            "type": "vless", "server": "node.example", "server_port": 443,
            "uuid": UUID, "flow": "xtls-rprx-vision",
            "tls": {"enabled": True, "server_name": "tls.example",
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {"enabled": True, "public_key": KEY, "short_id": "0123"}},
        })])

    def test_all_protocols_and_base64_envelopes(self):
        vmess = {"v":"2", "ps":"VMess", "add":"vmess.example", "port":"443", "id":UUID,
                 "aid":"0", "scy":"auto", "net":"ws", "type":"none", "host":"ws.example",
                 "path":"/path", "tls":"tls", "sni":"tls.example"}
        vmess_uri = "vmess://" + base64.b64encode(json.dumps(vmess).encode()).decode()
        ss_user = base64.urlsafe_b64encode(b"aes-256-gcm:secret%25").decode().rstrip("=")
        raw = ("\n".join([VLESS, vmess_uri,
                         "trojan://synthetic%3Apass@trojan.example:443?security=tls&type=grpc&serviceName=svc#T",
                         "ss://" + ss_user + "@ss.example:8388/#SS",
                         "hysteria2://unsupported@example.invalid:443#U"]) + "\n").encode()
        entries, skipped = convert(raw)
        self.assertEqual(skipped, 1)
        self.assertEqual(len(entries), 4)
        self.assertEqual(entries[1], ("VMess", {
            "type":"vmess", "server":"vmess.example", "server_port":443, "uuid":UUID,
            "alter_id":0, "security":"auto", "tls":{"enabled":True,"server_name":"tls.example"},
            "transport":{"type":"ws","path":"/path","headers":{"Host":"ws.example"}},
        }))
        self.assertEqual(entries[2], ("T", {
            "type":"trojan", "server":"trojan.example", "server_port":443,
            "password":"synthetic:pass", "tls":{"enabled":True},
            "transport":{"type":"grpc","service_name":"svc"},
        }))
        self.assertEqual(entries[3], ("SS", {
            "type":"shadowsocks", "server":"ss.example","server_port":8388,
            "method":"aes-256-gcm","password":"secret%25",
        }))
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            for padded in (True, False):
                data = encode(raw)
                if not padded:
                    data = data.rstrip(b"=")
                self.assertEqual(convert(data), (entries, skipped))

    def test_shadowsocks_legacy_and_plain_userinfo(self):
        legacy = base64.b64encode(b"aes-256-gcm:synthetic%25@node.example:443")
        entries, _ = convert(b"ss://" + legacy + b"#legacy")
        self.assertEqual(entries[0][1]["password"], "synthetic%25")
        entries, _ = convert(b"ss://aes-256-gcm:synthetic%25@node.example:443#plain")
        self.assertEqual(entries[0][1]["password"], "synthetic%")

    def test_transport_fields(self):
        for kind, query, expected in (
                ("ws", "path=%2Fa&host=ws.example", {"type":"ws","path":"/a","headers":{"Host":"ws.example"}}),
                ("httpupgrade", "path=%2Fa&host=ws.example", {"type":"httpupgrade","path":"/a","host":"ws.example"}),
                ("h2", "path=%2Fa&host=a.example%2Cb.example", {"type":"http","path":"/a","host":["a.example","b.example"]})):
            uri = f"vless://{UUID}@node.example:443?security=tls&type={kind}&{query}"
            entries, _ = convert(uri.encode())
            self.assertEqual(entries[0][1]["transport"], expected)

    def test_unsupported_or_malformed_supported_is_atomic(self):
        bad = [
            VLESS.replace("encryption=none", "encryption=unsupported"),
            VLESS.replace("&sid=0123", "&sid=badhex"),
            VLESS.replace("&fp=chrome", ""),
            VLESS.replace("type=tcp", "type=xhttp"),
            VLESS.replace("&encryption=none", "&allowInsecure=1"),
            VLESS.replace("&encryption=none", "&sid=abcd"),
            VLESS.replace("Germany%20REALITY", "%ZZ"),
            "trojan://SECRET_SENTINEL@node.example:443?detour=other",
            "ss://aes-256-gcm:secret@node.example:443/?plugin=obfs-local%3Bobfs%3Dinvalid",
            "vmess://" + base64.b64encode(b'{"v":"2","v":"2"}').decode(),
            "<html>error</html>",
        ]
        for line in bad:
            with self.subTest(case=bad.index(line)):
                with self.assertRaises(ConversionError) as caught:
                    convert((VLESS + "\n" + line).encode())
                self.assertNotIn("SECRET_SENTINEL", str(caught.exception))

    def test_no_supported_and_duplicate_labels_not_silently_removed(self):
        for data in (b"", b"hysteria2://x", b"eyJ4IjoxfQ=="):
            with self.assertRaises(ConversionError):
                convert(data)
        entries, skipped = convert((VLESS + "\n" + VLESS).encode())
        self.assertEqual(len(entries), 2)
        self.assertEqual(skipped, 0)

    def test_vless_defaults_and_explicit_empty_values(self):
        omitted = VLESS.replace("&sni=tls.example", "").replace("&sid=0123", "")
        for uri in (omitted, omitted.replace("&flow=", "&sid=&spx=&pqv=&flow=")):
            out = convert(uri.encode())[0][0][1]
            self.assertNotIn("server_name", out["tls"])
            self.assertEqual(out["tls"]["reality"]["short_id"], "")
        tls = f"vless://{UUID}@node.example:443?security=tls&flow=&packetEncoding=#TLS"
        out = convert(tls.encode())[0][0][1]
        self.assertEqual(out["tls"]["utls"], {"enabled":True,"fingerprint":"chrome"})
        self.assertEqual(out["packet_encoding"], "")
        self.assertNotIn("flow", out)
        for uri in (VLESS.replace("&fp=chrome","&fp="), VLESS.replace("&sni=tls.example","&sni="),
                    tls.replace("flow=&","flow=xtls-rprx-vision&type=ws&")):
            with self.assertRaises(ConversionError):
                convert(uri.encode())

    def test_reality_spiderx_does_not_change_outbound(self):
        expected = convert(VLESS.encode())
        for extension in ("", "&spx=", "&spx=%2F", "&spx=/", "&spx=%2Fsome-path",
                          "&pqv=", "&spx=%2F&pqv="):
            with self.subTest(extension=extension):
                self.assertEqual(convert(VLESS.replace("#", extension+"#").encode()), expected)

    def test_reality_pqv_and_unknown_extensions_fail_closed(self):
        reason = "REALITY post-quantum verification (pqv) is not supported"
        for extension in ("&pqv=private-sentinel", "&spx=%2F&pqv=private-sentinel"):
            with self.subTest(extension=extension):
                with self.assertRaises(ConversionError) as caught:
                    convert(VLESS.replace("#", extension+"#").encode())
                self.assertEqual(str(caught.exception), "entry 1 (vless): invalid: " + reason)
        # Only the REALITY SpiderX parameter is ignored: duplicate keys,
        # malformed escaping, controls and other security modes stay strict.
        for extension in ("&unknown=private-sentinel", "&spx=/&spx=/other",
                          "&spx=%ZZ", "&spx=%0A"):
            with self.assertRaises(ConversionError):
                convert(VLESS.replace("#", extension+"#").encode())
        for security in ("tls", "none"):
            with self.assertRaises(ConversionError):
                convert(f"vless://{UUID}@node.example:443?security={security}&spx=%2F".encode())

    def test_known_unsupported_vs_unknown_scheme(self):
        data = (VLESS + "\n" + "hysteria2://secret@example.invalid:443#known").encode()
        entries, skipped = convert(data)
        self.assertEqual((len(entries), skipped), (1, 1))
        for bad in ("vles://secret@example.invalid:443", "https://example.invalid", "hysteria2://#empty"):
            with self.assertRaises(ConversionError) as caught:
                convert((VLESS + "\n" + bad).encode())
            self.assertNotIn("secret", str(caught.exception))

    def test_plugin_conversion_and_classification(self):
        from urllib.parse import quote
        prefix = "ss://aes-256-gcm:synthetic@node.example:443/?plugin="
        def uri(value):
            return prefix+quote(value, safe="")+"#plugin"
        a = uri("v2ray-plugin;tls;host=ws.example;path=/ws;mux=0")
        b = uri("v2ray-plugin;mux=0;path=/ws;mode=websocket;host=ws.example;tls")
        expected = convert(a.encode())[0]
        self.assertEqual(expected, convert(b.encode())[0])
        self.assertEqual(expected[0][1]["network"], "tcp")
        self.assertEqual(expected[0][1]["plugin_opts"],
                         "mode=websocket;tls;host=ws.example;path=/ws;mux=0")
        default = convert(uri("v2ray-plugin").encode())[0][0][1]
        self.assertEqual(default["plugin_opts"], "mode=websocket;host=cloudfront.com;path=/;mux=1")
        for value in ("obfs-local", "obfs-local;obfs=http", "v2ray-plugin;mode=quic",
                      "v2ray-plugin;mux=2", "v2ray-plugin;fast-open"):
            skipped = []
            entries, count = convert((VLESS+"\n"+uri(value)).encode(), skipped=skipped)
            self.assertEqual((len(entries),count), (1,1))
            self.assertEqual(skipped[0][2], ("plugin","shadowsocks","node.example","443"))
        for value in ("v2ray-plugin;tls;tls", "v2ray-plugin;host=a\\;tls",
                      "v2ray-plugin;cert=/etc/passwd", "v2ray-plugin;insecure",
                      "v2ray-plugin;server", "v2ray-plugin;host=x;unknown=private-sentinel",
                      "v2ray-plugin;tls=false", "v2ray-plugin;path=not-absolute",
                      "v2ray-plugin;mux=abc", "arbitrary-executable"):
            with self.subTest(value=value), self.assertRaises(ConversionError) as caught:
                convert((VLESS+"\n"+uri(value)).encode())
            self.assertIn("entry 2 (shadowsocks): invalid:", str(caught.exception))
            self.assertNotIn("private-sentinel", str(caught.exception))
        for bad in (uri("obfs-local;obfs=http").replace(":443/",":0/"),
                    uri("obfs-local;obfs=http").replace("aes-256-gcm","bogus"),
                    uri("obfs-local;obfs=http").replace(":synthetic@",":@"),
                    uri("v2ray-plugin").replace("#","&plugin=duplicate#")):
            with self.assertRaises(ConversionError):
                convert((VLESS+"\n"+bad).encode())

    def test_known_transport_skip_and_malformed_rejection(self):
        tls = f"vless://{UUID}@node.example:443?security=tls&type=xhttp&path=%2Fws&mode=packet-up#other"
        self.assertEqual(convert((VLESS+"\n"+tls).encode())[1],1)
        for bad in (tls.replace(UUID,"bad"), tls.replace(":443",":0"),
                    tls.replace("#","&unknown=private-sentinel#"),
                    tls.replace("#","&allowInsecure=1#"), tls.replace("#","&fp=private-sentinel#")):
            with self.assertRaises(ConversionError) as caught:
                convert((VLESS+"\n"+bad).encode())
            self.assertIn("entry 2 (vless): invalid:",str(caught.exception))
            self.assertNotIn("private-sentinel",str(caught.exception))

    def test_duplicate_websocket_path(self):
        for scheme,credential in (("vless",UUID),("trojan","synthetic")):
            for security in (("tls","none") if scheme=="vless" else ("tls",)):
                prefix=f"{scheme}://{credential}@node.example:443"
                for uri_path, query_path in (("/example","%2Fexample"),("/a%2Fb","%2Fa%2Fb"),
                                             ("/a+b","%2Fa%2Bb"),("/a%2Bb","%2Fa%2Bb"),
                                             ("/%252F","%2F%252F"),("/%E2%82%AC","%2F%E2%82%AC")):
                    query=f"?security={security}&type=ws&path={query_path}#test"
                    self.assertEqual(convert((prefix+uri_path+query).encode()),
                                     convert((prefix+query).encode()))
                for path,query,reason in (
                        ("/a","type=ws&path=%2Fb","conflicting WebSocket paths"),
                        ("/a","type=ws","WebSocket query path is required"),
                        ("/a","type=ws&path=","WebSocket query path is required"),
                        ("/a","type=tcp&path=%2Fa","unexpected URI path for transport"),
                        ("/a","type=grpc&path=%2Fa","unexpected URI path for transport"),
                        ("/a","type=ws&path=%2Fa&path=%2Fa","duplicate parameter"),
                        ("/%ZZ","type=ws&path=%2Fa","invalid percent encoding"),
                        ("/%0A","type=ws&path=%2Fa","invalid text field"),
                        ("/a+b","type=ws&path=%2Fa+b","conflicting WebSocket paths"),
                        ("/%252F","type=ws&path=%2F%2F","conflicting WebSocket paths")):
                    with self.subTest(path=path,query=query),self.assertRaisesRegex(ConversionError,reason):
                        convert((prefix+path+"?security="+security+"&"+query).encode())

    def test_plugin_source_defaults_and_separators(self):
        from urllib.parse import quote
        from proxy_composite_contract import prepare_outbound
        def uri(opts):
            return ("ss://aes-256-gcm:synthetic@node.example:443/?plugin="+quote(opts,safe="")+"#plugin").encode()
        entries,_=convert(uri("v2ray-plugin;tls"))
        explicit,_=convert(uri("v2ray-plugin;tls;host=cloudfront.com;"))
        self.assertEqual(entries,explicit)
        out=entries[0][1]
        pinned,_,_,_=prepare_outbound(out,lambda _:"192.0.2.1")
        self.assertIn("host=cloudfront.com",pinned["plugin_opts"])
        with self.assertRaises(ValueError):
            prepare_outbound(dict(out,plugin_opts="tls"),lambda _:"192.0.2.1")
        for value in ("v2ray-plugin;tls;;host=ws.example","v2ray-plugin;tls;host=ws.example;;",
                      "v2ray-plugin;password=private-sentinel","v2ray-plugin;loglevel=private-sentinel",
                      "v2ray-plugin;disableAccessLog=private-sentinel","v2ray-plugin;fastOpen;cert=/secret"):
            with self.assertRaises(ConversionError) as caught:
                convert(uri(value))
            self.assertNotIn("private-sentinel",str(caught.exception))
        for value in ("v2ray-plugin;fastOpen","v2ray-plugin;loglevel=info","v2ray-plugin;loglevel=",
                      "v2ray-plugin;disableAccessLog","v2ray-plugin;mode=hysteria2;password=private-sentinel"):
            with self.assertRaisesRegex(ConversionError,"Skipped entries:") as caught:
                convert(uri(value))
            self.assertNotIn("private-sentinel",str(caught.exception))

    def test_safe_specific_diagnostics(self):
        from unittest.mock import patch
        for uri,reason in (
                (VLESS.replace("encryption=none","encryption=private-sentinel"),"unsupported VLESS encryption"),
                (VLESS.replace("&sni=tls.example","&sni="),"invalid TLS server name"),
                (VLESS.replace("&flow=xtls-rprx-vision","&flow=private-sentinel"),"unsupported VLESS flow"),
                (VLESS.replace("#","&alpn=h2,,http#"),"invalid ALPN configuration"),
                ("vmess://"+base64.b64encode(b'{"x":NaN}').decode(),"invalid JSON constant"),
                ("vmess://"+base64.b64encode(b'{}').decode(),"invalid VMess JSON structure"),
                ("ss://"+base64.b64encode(b'no-separator').decode()+"@node.example:443","invalid Shadowsocks userinfo"),
                ("vless://private-sentinel@[bad:443","invalid URI authority")):
            with self.assertRaisesRegex(ConversionError,reason) as caught:
                convert(uri.encode())
            self.assertNotIn("private-sentinel",str(caught.exception))
        with patch("subscription_converter._secure_uri",side_effect=RuntimeError("private-sentinel")):
            with self.assertRaisesRegex(ConversionError,"invalid URI or conversion failure") as caught:
                convert(VLESS.encode())
            self.assertNotIn("private-sentinel",str(caught.exception))
        with self.assertRaisesRegex(ConversionError,"Empty subscription payload"):
            convert(b" \n")
        with self.assertRaisesRegex(ConversionError,"hysteria2: unsupported protocol \\(2\\)"):
            convert(b"hysteria2://one\nhysteria2://two")

    def test_bounded_input(self):
        with self.assertRaises(ConversionError):
            convert(b"x" * (8 * 1024 * 1024 + 1))
        with self.assertRaises(ConversionError):
            convert((VLESS + "\n").encode() * 4097)
