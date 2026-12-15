"""C02 integration tests, with synthetic feeds and no actual VPN or sudo."""
import base64
import contextlib
import importlib.util
import io
import json
import multiprocessing
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1] / "src"
spec = importlib.util.spec_from_file_location("subscription_cli", ROOT / "cli.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)
sub = cli.subscription_module()
contract = cli.proxy_contract_module()
UUID = "11111111-1111-4111-8111-111111111111"
URL = "https://example.invalid/private-token"
FEED = ("vless://" + UUID + "@one.example:443?security=tls&type=tcp#One\n"
        "trojan://synthetic-password@two.example:443?security=tls#Two\n").encode()


def cli_process(action, name, feed, entered, release, started, results):
    """Run actual CLI transactions in independent processes with explicit gates."""
    import subscription_state
    original_remove = subscription_state._Writer.remove

    def gate():
        entered.set()
        if not release.wait(10):
            raise RuntimeError("fixture gate timeout")

    def fetch(*args, **kwargs):
        gate()
        return feed

    def remove(writer):
        gate()
        return original_remove(writer)

    args = ["subscription", action, name]
    if action == "add":
        args += ["--url-stdin"]
    out, err = io.StringIO(), io.StringIO()
    started.set()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
         mock.patch("sys.stdin", io.StringIO(URL+"\n")), \
         mock.patch.object(sub, "fetch", side_effect=fetch), \
         mock.patch.object(sub, "validate_profiles"), \
         mock.patch.object(subscription_state._Writer, "remove", remove):
        results.put((cli.main(args), out.getvalue(), err.getvalue()))


class SubscriptionIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.profiles = self.root / "profiles"
        self.profiles.mkdir()
        (self.profiles / "proxy").mkdir()
        (self.profiles / "routes").mkdir()
        env = mock.patch.dict(os.environ, {"VPN_ROUTE_PROFILE_DIR": str(self.profiles),
                         "XDG_STATE_HOME": str(self.root / "state"),
                         "VPN_ROUTE_SINGBOX_BIN": "/synthetic/sing-box"})
        env.start()
        self.addCleanup(env.stop)
        self.store = sub.SubscriptionStore(self.profiles)
        self.fetch = mock.patch.object(sub, "fetch", return_value=FEED).start()
        self.addCleanup(mock.patch.stopall)
        self.check = mock.patch.object(sub.subprocess, "run", return_value=mock.Mock(returncode=0)).start()

    def invoke(self, *args, url=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
             mock.patch("sys.stdin", io.StringIO(url or "")):
            code = cli.main(["subscription", *args])
        self.assertNotIn(URL, out.getvalue() + err.getvalue())
        self.assertNotIn("synthetic-password", out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def add(self, name="provider"):
        result = self.invoke("add", name, "--url-stdin", url=URL+"\n")
        self.assertEqual(result[0], 0, result)
        return result

    def test_cli_add_discover_update_and_remove(self):
        self.assertEqual(self.invoke("list")[0], 0)
        self.assertFalse(self.fetch.called)
        self.assertIn("added=2", self.add()[1])
        self.assertEqual(set(cli.profiles()), {"provider/one", "provider/two"})
        self.assertIn("provider\t2", self.invoke("list")[1])
        self.assertEqual(self.invoke("add", "provider", "--url-stdin", url=URL)[0], 1)
        self.assertEqual(self.fetch.call_count, 1)
        entries = cli.profiles()
        dig = cli.profile_digest(entries["provider/one"][1])
        self.fetch.return_value = b"\n".join(reversed(FEED.splitlines()))
        self.assertIn("unchanged=2", self.invoke("update", "provider")[1])
        self.assertEqual(cli.profile_digest(cli.profiles()["provider/one"][1]), dig)
        self.assertEqual(self.invoke("remove", "provider")[0], 0)
        self.assertEqual(cli.profiles(), {})
        self.assertEqual(self.invoke("remove", "provider")[0], 1)
        self.assertEqual(self.invoke("update", "--all")[0], 0)
        self.assertEqual(self.fetch.call_count, 2)

    def test_reality_spiderx_import_and_update(self):
        key = base64.urlsafe_b64encode(bytes(range(1, 33))).decode().rstrip("=")
        reality = (f"vless://{UUID}@node.example:443?security=reality&type=tcp"
                   f"&sni=tls.example&fp=chrome&pbk={key}&sid=abcdef12&flow=xtls-rprx-vision")
        tls = f"vless://{UUID}@tls.example:443?security=tls#TLS\n"
        for encode in (lambda data: data, base64.b64encode):
            for mixed in (False, True):
                with self.subTest(encoding=encode.__name__, mixed=mixed):
                    def feed(extension):
                        return encode(((tls if mixed else "") + reality + extension + "#REALITY\n").encode())
                    # The mocked subprocess is only the native check boundary.
                    # Inspect the actual batch bytes before publication.
                    checked = []
                    def native_check(args, **kwargs):
                        self.assertEqual(args[:2], ["/synthetic/sing-box", "check"])
                        config = json.loads(Path(args[args.index("-c")+1]).read_text())
                        checked.extend(config["outbounds"])
                        return mock.Mock(returncode=0)
                    self.check.side_effect = native_check
                    self.fetch.return_value = feed("&spx=%2F")
                    self.assertIn(f"added={2 if mixed else 1}", self.add()[1])
                    before = self.store.load("provider")["profiles"]
                    expected = {"provider/reality"} | ({"provider/tls"} if mixed else set())
                    self.assertEqual(set(cli.profiles()), expected)
                    self.assertEqual(len(checked), len(expected))
                    outbound = before["reality"]["outbound"]
                    self.assertEqual(outbound["tls"]["reality"],
                                     {"enabled":True,"public_key":key,"short_id":"abcdef12"})
                    self.assertEqual(outbound["tls"]["server_name"], "tls.example")
                    self.assertEqual(outbound["flow"], "xtls-rprx-vision")
                    self.assertNotIn("spx", json.dumps(checked))
                    digest = cli.profile_digest(cli.profiles()["provider/reality"][1])
                    with contextlib.redirect_stdout(io.StringIO()) as out:
                        self.assertEqual(cli.main(["list"]), 0)
                    self.assertIn("provider/reality", out.getvalue())
                    for command in ("run", "check"):
                        self.assertIn("reality", [v for _, v, _ in
                                                  cli.completion_suggestions([command, "provider"])])
                    with mock.patch.object(cli, "ensure_manager", return_value=(
                            mock.Mock(recv=mock.Mock(side_effect=BlockingIOError)),
                            {"namespace":"fixture"})) as manager, \
                         mock.patch.object(cli, "run_user_application", return_value=0):
                        self.assertEqual(cli.main(["run","provider/reality","--","true"]),0)
                        self.assertEqual(manager.call_args.args[:2], ("provider/reality","proxy"))
                        self.assertEqual(cli.profile_digest(manager.call_args.args[2]),digest)
                    with mock.patch.object(cli, "check_profile", return_value=0) as check, \
                         contextlib.redirect_stdout(io.StringIO()):
                        self.assertEqual(cli.main(["check","provider/reality"]),0)
                        self.assertEqual(check.call_args.args[0],"provider/reality")
                    for extension in ("&spx=/other", ""):
                        self.fetch.return_value = feed(extension)
                        result = self.invoke("update", "provider")
                        self.assertEqual(result[0], 0, result)
                        self.assertIn(f"unchanged={len(expected)}", result[1])
                        self.assertEqual(self.store.load("provider")["profiles"], before)
                        self.assertEqual(cli.profile_digest(cli.profiles()["provider/reality"][1]), digest)
                    last_good = self.store.load("provider")
                    checks_before = len(checked)
                    self.fetch.return_value = feed("&spx=%2F&pqv=private-sentinel")
                    code, out, err = self.invoke("update", "provider")
                    self.assertEqual(code,1)
                    self.assertIn("REALITY post-quantum verification (pqv) is not supported",err)
                    self.assertNotIn("private-sentinel",out+err)
                    current = self.store.load("provider")
                    self.assertEqual(current["profiles"],last_good["profiles"])
                    self.assertEqual(current["last_success_at"],last_good["last_success_at"])
                    self.assertEqual(current["last_result"],"failed")
                    self.assertEqual(len(checked),checks_before)
                    self.assertEqual(cli.profile_digest(cli.profiles()["provider/reality"][1]),digest)
                    self.assertEqual(self.invoke("remove","provider")[0],0)

    def test_mixed_plugin_subscription_update_policy(self):
        from urllib.parse import quote
        def ss(label, plugin=None):
            return ("ss://aes-256-gcm:synthetic@ss.example:443/"+
                    ("?plugin="+quote(plugin,safe="") if plugin else "")+"#"+label+"\n").encode()
        good = "v2ray-plugin;tls;host=ws.example;path=/ws;mux=0"
        equivalent = "v2ray-plugin;mux=0;mode=websocket;path=/ws;host=ws.example;tls"
        unsupported = "obfs-local;obfs=http"
        for encode in (lambda x:x, base64.b64encode):
            raw = FEED+ss("plain")+ss("plugin",good)+ss("skip",unsupported)+b"hysteria2://synthetic@node.example:443#hy\n"
            self.fetch.return_value=encode(raw)
            result=self.add()
            self.assertIn("added=4",result[1])
            self.assertIn("unsupported=2",result[1])
            self.assertIn("shadowsocks: unsupported plugin (1)",result[1])
            before=self.store.load("provider")["profiles"]
            source=cli.profiles()["provider/plugin"][1]
            digest=cli.profile_digest(source)
            with mock.patch.object(cli,"resolve_ipv4",return_value="192.0.2.1"):
                config,ip,port,network,_=cli.read_proxy(source,self.root)
            self.assertEqual(network,"tcp")
            self.assertEqual(contract.validate_standalone_config(json.loads(config.read_text()),ip,port,network)["outbounds"][0]["network"],"tcp")
            for index in (0,1):
                target=self.root/f"plugin-{index}.json"
                peer=cli.compile_composite_proxy(source,target,lambda _:"192.0.2.1")
                self.assertEqual(peer["network"],"tcp")
                self.assertEqual(json.loads(target.read_text())["outbounds"][0]["plugin_opts"],
                                 json.loads(config.read_text())["outbounds"][0]["plugin_opts"])
            self.fetch.return_value=encode(raw.replace(ss("plugin",good),ss("plugin",equivalent))+ss("newskip",unsupported))
            result=self.invoke("update","provider")
            self.assertEqual(result[0],0,result)
            self.assertIn("unchanged=4",result[1])
            self.assertEqual(cli.profile_digest(cli.profiles()["provider/plugin"][1]),digest)
            self.assertEqual(self.store.load("provider")["profiles"],before)
            self.fetch.return_value=encode(raw.replace(ss("skip",unsupported),ss("skip",good)))
            self.assertEqual(self.invoke("update","provider")[0],0)
            last=self.store.load("provider")
            for bad in (raw.replace(ss("plugin",good),ss("plugin",unsupported)),
                        raw+ss("plugin",unsupported), ss("skip",unsupported),
                        raw+ss("invalid","v2ray-plugin;cert=/private/sentinel"),
                        raw+ss("bad","v2ray-plugin;tls;tls")):
                self.fetch.return_value=encode(bad)
                result=self.invoke("update","provider")
                self.assertEqual(result[0],1,result)
                self.assertNotIn("/private/sentinel",result[2])
                current=self.store.load("provider")
                self.assertEqual(current["profiles"],last["profiles"])
                self.assertEqual(current["last_success_at"],last["last_success_at"])
            self.fetch.return_value=encode(raw.replace(ss("skip",unsupported),ss("skip",good)))
            self.check.reset_mock()
            self.check.side_effect=OSError("native secret")
            self.assertEqual(self.invoke("update","provider")[0],1)
            self.assertEqual(self.store.load("provider")["profiles"],last["profiles"])
            self.check.assert_called_once()
            self.check.side_effect=None
            self.assertEqual(self.invoke("remove","provider")[0],0)
        self.fetch.return_value=ss("skip",unsupported)
        self.assertEqual(self.invoke("add","provider","--url-stdin",url=URL)[0],1)
        self.assertEqual(self.store.names(),[])

    def test_unsupported_context_and_transport_credentials(self):
        from urllib.parse import quote
        def ss(label,opts):
            return ("ss://aes-256-gcm:synthetic@ss.example:443/?plugin="+quote(opts,safe="")+"#"+label+"\n").encode()
        good=ss("plugin","v2ray-plugin")
        bad=ss("plugin","v2ray-plugin;mux=2")
        self.fetch.return_value=FEED+good
        self.assertEqual(self.add()[0],0)
        before=self.store.load("provider")
        for payload,reason in ((FEED+bad,"Previously supported profile became unsupported"),
                               (FEED+bad+bad.replace(b"#plugin",b"#other")+good,"Ambiguous duplicate node identity"),
                               (bad,"Skipped entries:"),
                               (FEED+ss("private-sentinel","v2ray-plugin")+ss("skip","v2ray-plugin;mode=hysteria2;password=private-sentinel"),"Node name contains known authentication or URL material")):
            self.fetch.return_value=payload
            code,out,err=self.invoke("update","provider")
            self.assertEqual(code,1,(out,err))
            self.assertIn(reason,err)
            self.assertNotIn("private-sentinel",out+err)
            current=self.store.load("provider")
            self.assertEqual(current["profiles"],before["profiles"])
            self.assertEqual(current["last_success_at"],before["last_success_at"])
        self.fetch.return_value=FEED+bad
        self.assertIn("entry 3 (shadowsocks)",self.invoke("update","provider")[2])

    def test_equivalent_websocket_update_preserves_shared_and_composite_snapshots(self):
        old_feed=FEED.replace(b"one.example:443?security=tls&type=tcp",
                              b"one.example:443/ws?security=tls&type=ws&path=%2Fws")
        new_feed=old_feed.replace(b"one.example:443/ws?",b"one.example:443?")
        self.fetch.return_value=old_feed
        self.assertEqual(self.add()[0],0)
        policy={"version":1,"connections":{"default":"provider/one","work":"provider/two"},
                "routing":{"default":"default","rules":[{"via":"work","destinations":["10.0.0.0/8"]}]},
                "dns":{"default_servers":["8.8.8.8"],"rules":[]}}
        route=self.profiles/"routes"/"combo.json"
        route.write_text(json.dumps(policy))
        before=cli.profiles()
        snapshot=cli.capture_profile("composite",route,before)
        source=before["provider/one"][1]
        digest=cli.profile_digest(source)
        composite_digest=cli.profile_digest(snapshot)
        profiles=self.store.load("provider")["profiles"]
        self.fetch.return_value=new_feed
        result=self.invoke("update","provider")
        self.assertEqual(result[0],0,result)
        self.assertIn("added=0 updated=0 unchanged=2 removed=0 unsupported=0",result[1])
        self.assertEqual(self.store.load("provider")["profiles"],profiles)
        after=cli.profiles()
        self.assertEqual(source.read_bytes(),after["provider/one"][1].read_bytes())
        self.assertEqual(digest,cli.profile_digest(after["provider/one"][1]))
        self.assertEqual(composite_digest,cli.profile_digest(cli.capture_profile("composite",route,after)))
        # Admission accepts the previous manager digest (no false snapshot rejection).
        runtime=self.root/"runtime"
        runtime.mkdir(mode=0o700)
        with mock.patch.dict(os.environ,XDG_RUNTIME_DIR=str(runtime)), \
             mock.patch.object(cli,"tunnel_session",side_effect=RuntimeError("admission fixture")) as tunnel:
            with self.assertRaisesRegex(RuntimeError,"admission fixture"):
                cli.manager_main("provider/one",digest)
            tunnel.assert_called_once()

    def test_failed_add_and_update_keep_last_good(self):
        self.fetch.return_value = b"not a subscription"
        self.assertEqual(self.invoke("add", "provider", "--url-stdin", url=URL)[0], 1)
        self.assertEqual(self.store.names(), [])
        self.fetch.return_value = FEED
        self.add()
        old = self.store.load("provider")
        for failure in ("fetch", "convert", "schema"):
            self.fetch.side_effect = sub.FetchError("Request failed") if failure == "fetch" else None
            self.fetch.return_value = b"bad" if failure == "convert" else FEED
            self.check.side_effect = OSError("native secret error") if failure == "schema" else None
            self.assertEqual(self.invoke("update", "provider")[0], 1)
            current = self.store.load("provider")
            self.assertEqual(current["profiles"], old["profiles"])
            self.assertEqual(current["last_success_at"], old["last_success_at"])
            self.assertEqual(current["last_result"], "failed")

    def test_update_all_independent(self):
        self.add("a")
        self.add("b")
        self.fetch.side_effect = [sub.FetchError("Request failed"), FEED]
        result = self.invoke("update", "--all")
        self.assertEqual(result[0], 1)
        self.assertIn("a:", result[2])
        self.assertIn("b:", result[1])
        self.assertEqual(self.store.load("a")["last_result"], "failed")
        self.assertEqual(self.store.load("b")["last_result"], "success")

    def test_identity_change_and_new_slug_collision(self):
        self.add()
        before = self.store.load("provider")["profiles"]
        digest = cli.profile_digest(cli.profiles()["provider/one"][1])
        self.fetch.return_value = FEED.replace(UUID.encode(), b"22222222-2222-4222-8222-222222222222")
        self.assertIn("updated=1 unchanged=1", self.invoke("update", "provider")[1])
        rotated = self.store.load("provider")["profiles"]
        self.assertEqual(rotated["one"]["identity"], before["one"]["identity"])
        self.assertNotEqual(cli.profile_digest(cli.profiles()["provider/one"][1]), digest)
        self.fetch.return_value = self.fetch.return_value.replace(b"one.example", b"new.example") + \
            b"trojan://different@three.example:443?security=tls#one\n"
        self.assertIn("added=2 updated=0 unchanged=1 removed=1", self.invoke("update", "provider")[1])
        after = self.store.load("provider")["profiles"]
        self.assertNotIn("one", after)
        self.assertEqual(len(after), 3)
        self.assertIn(["One","vless","new.example","443"], [e["identity"] for e in after.values()])
        self.fetch.return_value += self.fetch.return_value.splitlines()[0] + b"\n"
        self.assertEqual(self.invoke("update", "provider")[0], 1)
        self.assertEqual(self.store.load("provider")["profiles"], after)

    def test_replacement_does_not_inherit_removed_slug(self):
        for changed in (
                f"vless://{UUID}@new.example:443?security=tls#Germany%20REALITY",
                f"vless://{UUID}@old.example:444?security=tls#Germany%20REALITY",
                f"vless://{UUID}@new.example:443?security=tls#Germany-REALITY",
                "trojan://synthetic-password@new.example:443#Germany%20REALITY"):
            with self.subTest(replacement=changed.split("://")[0]):
                self.fetch.return_value = (f"vless://{UUID}@old.example:443?security=tls#Germany%20REALITY\n").encode()
                self.add()
                old = self.store.load("provider")["profiles"]
                self.assertEqual(list(old), ["germany-reality"])
                policy = {"version":1,"connections":{"default":"provider/germany-reality","work":"manual"}}
                route = self.profiles/"routes"/"combo.json"
                route.write_text(json.dumps(policy))
                (self.profiles/"proxy"/"manual.json").write_text("{}")
                self.fetch.return_value = changed.encode()
                result = self.invoke("update", "provider")
                self.assertEqual(result[0], 0, result)
                self.assertIn("added=1 updated=0 unchanged=0 removed=1", result[1])
                after = self.store.load("provider")["profiles"]
                self.assertEqual(len(after), 1)
                self.assertNotIn("germany-reality", after)
                self.assertTrue(next(iter(after)).startswith("germany-reality-"))
                with self.assertRaisesRegex(ValueError, "Missing"):
                    cli.capture_profile("composite", route, cli.profiles())
                self.assertEqual(self.invoke("remove","provider")[0],0)

    def test_corrupt_state_isolated_and_not_repaired_on_update(self):
        self.add("broken")
        self.add("healthy")
        manual = self.profiles / "proxy" / "manual.json"
        manual.write_text("{}")
        path = self.root / "state" / "vpn-route" / "subscriptions" / self.store.scope / "broken.json"
        good = path.read_text()
        variants = [
            good.replace('"server_port":443', '"server_port":1e999', 1),
            good.replace('"password":"synthetic-password"', '"password":123', 1),
            good.replace('"server":"one.example"', '"server":"invalid/host"', 1),
            good.replace('"tls":{', '"detour":"secret-sentinel","tls":{', 1),
        ]
        for raw in variants:
            self.assertNotEqual(raw, good)
            path.write_text(raw)
            out = io.StringIO()
            with contextlib.redirect_stderr(out):
                self.assertEqual(set(cli.profiles()), {"manual","healthy/one","healthy/two"})
            self.assertIn("invalid subscription state: broken", out.getvalue())
            self.assertNotIn("secret-sentinel", out.getvalue())
            self.assertEqual(self.invoke("update","broken")[0], 1)
            self.assertEqual(path.read_text(), raw)
            self.assertEqual(self.invoke("list")[0], 1)
        self.assertEqual(self.invoke("remove","broken")[0], 0)
        self.assertEqual(set(cli.profiles()), {"manual","healthy/one","healthy/two"})

    def test_normal_url_components_and_short_password_are_not_substrings(self):
        url = "https://example.invalid/s/api/subscription/fixture-token?type=1&format=base64"
        self.fetch.return_value = (f"vless://{UUID}@one.example:443?security=none#Sweden\n"
                                  "trojan://a@two.example:443#Japan\n"
                                  "trojan://b@three.example:443#Germany%201\n"
                                  "trojan://c@four.example:443#Base64%20test\n").encode()
        code, out, err = self.invoke("add", "provider", "--url-stdin", url=url+"\n")
        self.assertEqual(code,0,(out,err))
        self.assertEqual(set(cli.profiles()), {"provider/sweden","provider/japan",
                         "provider/germany-1","provider/base64-test"})
        old = self.store.load("provider")["profiles"]
        self.fetch.return_value = self.fetch.return_value.replace(b"trojan://a@",b"trojan://rotated-password@")
        self.assertEqual(self.invoke("update","provider")[0],0)
        self.assertEqual(set(self.store.load("provider")["profiles"]), set(old))
        for bad in (b"#fixture%20token", b"#rotated-password"):
            good = self.store.load("provider")["profiles"]
            self.fetch.return_value = self.fetch.return_value.replace(b"#Sweden",bad)
            self.assertEqual(self.invoke("update","provider")[0],1)
            self.assertEqual(self.store.load("provider")["profiles"],good)
            self.fetch.return_value = self.fetch.return_value.replace(bad,b"#Sweden")

    def test_c02_v1_legacy_state_read_update_digest_and_sensitive_recovery(self):
        # Canonical fixture from the old v1 serializer/identity contract, not
        # generated by the current name allocation/publication code.
        fixture = (ROOT.parent/"tests"/"fixtures"/"c02-v1.json").read_bytes()
        with self.store.writer("provider"):
            pass
        path = self.root/"state"/"vpn-route"/"subscriptions"/self.store.scope/"provider.json"
        path.write_bytes(fixture)
        path.chmod(0o600)
        self.assertEqual(self.invoke("list")[0],0)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["list"]),0)
        self.assertIn("provider/sweden",out.getvalue())
        self.assertIn("provider/germany-1",out.getvalue())
        entries = cli.profiles()
        dig = cli.profile_digest(entries["provider/sweden"][1])
        for command in ("run","check"):
            self.assertIn("sweden", [v for _,v,_ in cli.completion_suggestions([command,"provider"])])
        with mock.patch.object(cli,"ensure_manager",return_value=(
                mock.Mock(recv=mock.Mock(side_effect=BlockingIOError)),{"namespace":"fixture"})) as manager, \
             mock.patch.object(cli,"run_user_application",return_value=0):
            self.assertEqual(cli.main(["run","provider/sweden","--","true"]),0)
            self.assertEqual(cli.profile_digest(manager.call_args.args[2]),dig)
        with mock.patch.object(cli,"check_profile",return_value=0) as check, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["check","provider/sweden"]),0)
            self.assertEqual(check.call_args.args[0],"provider/sweden")
        self.fetch.return_value = (f"vless://{UUID}@two.example:443?security=none#Germany%201\n"
                                  "trojan://synthetic-password@one.example:443#Sweden\n").encode()
        policy = {"connections":{"default":"provider/sweden","work":"provider/germany-1"}}
        route = self.profiles/"routes"/"combo.json"
        route.write_text(json.dumps(policy))
        composite_digest = cli.profile_digest(route)
        self.assertEqual(path.read_bytes(),fixture)
        self.assertEqual(self.store.load("provider")["version"],1)
        self.check.side_effect=OSError("native secret")
        self.assertEqual(self.invoke("update","provider")[0],1)
        failed=self.store.load("provider")
        self.assertEqual(failed["version"],1)
        self.assertEqual(failed["profiles"],json.loads(fixture)["profiles"])
        self.check.side_effect=None
        # A failed atomic replacement must not upgrade even after all schema
        # checks. An already-open reader still sees the old complete document.
        import subscription_state
        with mock.patch.object(subscription_state.os,"replace",side_effect=OSError("private-sentinel")):
            self.assertEqual(self.invoke("update","provider")[0],1)
        self.assertEqual(self.store.load("provider"),failed)
        with path.open("rb") as reader:
            code, out, err = self.invoke("update","provider")
            self.assertEqual(json.load(reader),failed)
        self.assertEqual(code,0,(out,err))
        self.assertIn("added=0 updated=0 unchanged=2 removed=0",out)
        upgraded=self.store.load("provider")
        self.assertEqual(upgraded["version"],2)
        self.assertEqual(upgraded["profiles"]["sweden"]["identity"],["Sweden","trojan","one.example","443"])
        self.assertEqual(cli.profile_digest(cli.profiles()["provider/sweden"][1]),dig)
        self.assertEqual(cli.profile_digest(route),composite_digest)
        runtime=self.root/"runtime"
        runtime.mkdir(mode=0o700)
        with mock.patch.dict(os.environ,XDG_RUNTIME_DIR=str(runtime)), \
             mock.patch.object(cli,"tunnel_session",side_effect=RuntimeError("admission fixture")) as tunnel:
            with self.assertRaisesRegex(RuntimeError,"admission fixture"):
                cli.manager_main("provider/sweden",dig)
            tunnel.assert_called_once()

        # A previous document can actually contain URL material in its slug.
        # Withhold the entire catalog, not the structural document/URL needed
        # for explicit update. Do not silently rename retained identities.
        old = self.store.load("provider")
        old["profiles"]["fixture-token"] = old["profiles"].pop("sweden")
        old["profiles"]["fixture-token"]["identity"][0] = "fixture-token"
        path.write_text(json.dumps(old))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertNotIn("provider/fixture-token",cli.profiles())
        self.assertIn("sensitive profile names",err.getvalue())
        self.assertNotIn("fixture-token",err.getvalue())
        self.assertEqual(self.invoke("list")[0],0)
        self.assertEqual(self.invoke("update","provider")[0],0)
        self.assertIn("provider/sweden",cli.profiles())
        self.assertNotIn("provider/fixture-token",cli.profiles())

    def test_repeated_labels_stable_names_and_endpoint_replacement(self):
        def node(host, port=443, label="Germany"):
            return f"vless://{UUID}@{host}:{port}?security=tls#{label}\n".encode()
        a=node("z.example"); b=node("a.example"); c=node("a.example",444)
        self.fetch.return_value=a
        self.add()
        old=self.store.load("provider")["profiles"]
        self.assertEqual(list(old),["germany"])
        digest=cli.profile_digest(cli.profiles()["provider/germany"][1])
        self.fetch.return_value=b+c+a
        self.assertIn("added=2 updated=0 unchanged=1 removed=0",self.invoke("update","provider")[1])
        group=self.store.load("provider")["profiles"]
        self.assertEqual(group["germany"],old["germany"])
        self.assertEqual(len(group),3)
        self.assertTrue(all(n=="germany" or n.startswith("germany-") for n in group))
        self.assertEqual(cli.profile_digest(cli.profiles()["provider/germany"][1]),digest)
        self.fetch.return_value=a+c+b
        self.assertIn("unchanged=3",self.invoke("update","provider")[1])
        self.assertEqual(self.store.load("provider")["profiles"],group)
        self.fetch.return_value=c
        self.assertIn("unchanged=1 removed=2",self.invoke("update","provider")[1])
        remaining=self.store.load("provider")["profiles"]
        self.assertEqual(remaining,{n:e for n,e in group.items() if e["outbound"]["server_port"]==444})
        self.fetch.return_value=node("replacement.example",444)
        self.assertIn("added=1 updated=0 unchanged=0 removed=1",self.invoke("update","provider")[1])
        self.assertFalse(set(remaining)&set(self.store.load("provider")["profiles"]))

    def test_name_allocation_for_all_protocols_and_normalized_collisions(self):
        # Same endpoint with different protocol/label, and names requiring
        # truncation and normalized collision handling.
        entries=[]
        for kind,auth in (("vless",{"uuid":UUID}),("vmess",{"uuid":UUID,"security":"auto"}),
                          ("trojan",{"password":"synthetic-password"}),
                          ("shadowsocks",{"method":"aes-256-gcm","password":"synthetic-password"})):
            for label,host,port in (("Group","a.example",443),("Group","b.example",443),
                                    ("Group","a.example",444),("group","a.example",443),
                                    ("Other","a.example",443),("A"*100,"c.example",443),
                                    ("A"*100,"d.example",443),("","a.example",443)):
                entries.append((label,{"type":kind,"server":host,"server_port":port,**auth}))
        first=sub.names_for(entries,{})
        self.assertEqual(len(first),len(entries))
        self.assertEqual(first,sub.names_for(list(reversed(entries)),{}))
        self.assertEqual(first,sub.names_for(list(reversed(entries)),first))
        for name,entry in first.items():
            self.assertLessEqual(len(name),64)
            if len(entry["identity"])==4:
                self.assertNotIn("example",name)
            else:
                self.assertIn("example",name)

    def test_legacy_rotation_and_public_name_validation(self):
        from subscription_state import validate_public_names, StateError
        self.add()
        old=self.store.load("provider")
        old["version"]=1
        for e in old["profiles"].values():
            e["identity"]=e["identity"][:2]
        with self.store.writer("provider") as writer:
            writer.publish(old)
        self.fetch.return_value=FEED.replace(UUID.encode(),b"22222222-2222-4222-8222-222222222222")
        self.assertIn("added=0 updated=1 unchanged=1 removed=0",self.invoke("update","provider")[1])
        new=self.store.load("provider")
        self.assertEqual(new["version"],2)
        self.assertEqual(set(new["profiles"]),set(old["profiles"]))
        # A fallback slug can itself equal a known short password even when
        # the source label does not contain it.
        with self.assertRaisesRegex(StateError,"known authentication"):
            sub.names_for([("🚀",{"type":"trojan","server":"example.invalid",
                                 "server_port":443,"password":"trojan"})],{})
        for mode in ("label","slug"):
            bad=json.loads(json.dumps(new))
            if mode=="label":
                bad["profiles"]["one"]["identity"][0]="synthetic-password"
            else:
                bad["profiles"]["synthetic-password"]=bad["profiles"].pop("one")
            with self.assertRaisesRegex(StateError,"known authentication"):
                validate_public_names(bad)
        self.fetch.return_value=FEED.replace(b"#One",b"#synthetic-password")
        self.assertEqual(self.invoke("update","provider")[0],1)
        self.assertEqual(self.store.load("provider")["profiles"],new["profiles"])

    def test_endpoint_aware_duplicate_diagnostics(self):
        a=FEED.splitlines()[0]+b"\n"
        self.fetch.return_value=a
        self.add()
        old=self.store.load("provider")["profiles"]
        for duplicate,reason in ((a,"Duplicate proxy entry"),
                                 (a.replace(UUID.encode(),b"22222222-2222-4222-8222-222222222222"),"Ambiguous duplicate node identity"),
                                 (a.replace(b"type=tcp",b"type=ws&path=%2Fws"),"Ambiguous duplicate node identity")):
            self.fetch.return_value=a+b"hysteria2://synthetic@example.invalid:443#skip\n"+duplicate
            code,out,err=self.invoke("update","provider")
            self.assertEqual(code,1,(out,err))
            self.assertIn("entries 1 and 3 (vless)",err)
            self.assertIn(reason,err)
            for private in (UUID,"one.example","443","One"):
                self.assertNotIn(private,err)
            self.assertEqual(self.store.load("provider")["profiles"],old)

    def test_endpoint_aware_unsupported_transitions_including_legacy(self):
        from urllib.parse import quote
        def node(host,unsupported=False):
            opts=quote("v2ray-plugin;mux=2" if unsupported else "v2ray-plugin",safe="")
            return f"ss://aes-256-gcm:synthetic@{host}:443/?plugin={opts}#Germany\n".encode()
        a=node("a.example"); b=node("b.example")
        self.fetch.return_value=FEED+a+node("b.example",True)+node("c.example",True)
        self.assertIn("added=3",self.add()[1])
        old=self.store.load("provider")
        # A valid legacy document can have one SS profile per label/protocol.
        legacy=json.loads(json.dumps(old))
        legacy["version"]=1
        for e in legacy["profiles"].values():
            e["identity"]=e["identity"][:2]
        with self.store.writer("provider") as writer:
            writer.publish(legacy)
        for payload,diagnostic in ((FEED+node("a.example",True)+b,"entry 3 (shadowsocks): Previously supported"),
                                  (FEED+a+node("a.example",True),"entries 3 and 4 (shadowsocks): Ambiguous"),
                                  (FEED+a+node("c.example",True)*2,"entries 4 and 5 (shadowsocks): Ambiguous")):
            self.fetch.return_value=payload
            code,out,err=self.invoke("update","provider")
            self.assertEqual(code,1,(out,err))
            current=self.store.load("provider")
            self.assertIn(diagnostic,err)
            self.assertNotIn("a.example",err)
            self.assertNotIn("Germany",err)
            self.assertEqual(current["version"],1)
            self.assertEqual(current["profiles"],legacy["profiles"])
        self.fetch.return_value=FEED+a+b
        self.assertIn("added=1 updated=0 unchanged=3",self.invoke("update","provider")[1])
        self.assertEqual(self.store.load("provider")["version"],2)
        self.fetch.return_value=FEED+b+node("d.example",True)
        self.assertIn("added=0 updated=0 unchanged=3 removed=1 unsupported=1",self.invoke("update","provider")[1])
        with self.store.writer("legacy") as writer:
            writer.publish(legacy)
        self.assertEqual(self.invoke("remove","legacy")[0],0)
        self.assertEqual(self.store.names(),["provider"])

    def test_read_proxy_preserves_safe_resolution_reason(self):
        self.add()
        with mock.patch.object(cli,"resolve_ipv4",side_effect=OSError("secret-sentinel")):
            with self.assertRaisesRegex(ValueError,"^proxy endpoint resolution failed$"):
                cli.read_proxy(cli.profiles()["provider/one"][1],self.root)

    def test_unknown_scheme_and_known_secrets_preserve_last_good(self):
        self.add()
        old = self.store.load("provider")["profiles"]
        for feed in (
            FEED.replace(b"vless://", b"vles://"),
            FEED.replace(b"#One", b"#synthetic-password"),
            FEED.replace(b"#One", b"#private%20token"),
            FEED.replace(b"#One", ("#"+UUID).encode())):
            self.fetch.return_value = feed
            code, out, err = self.invoke("update","provider")
            self.assertEqual(code,1,(out,err))
            self.assertNotIn("private-token",out+err)
            self.assertNotIn(UUID,out+err)
            self.assertEqual(self.store.load("provider")["profiles"], old)

    def test_safe_diagnostics_no_native_or_old_log_replay(self):
        log = self.root / "manager.log"
        log.write_text("vpn-route: Profile changed during tunnel startup\n")
        offset = log.stat().st_size
        with log.open("a") as stream:
            stream.write("native error: synthetic-password\n")
        self.assertIsNone(cli.safe_startup_reason([log],offset=offset))
        with log.open("a") as stream:
            stream.write("vpn-route: sing-box exited before TUN initialization\n")
        self.assertEqual(cli.safe_startup_reason([log],offset=offset),
                         "sing-box exited before TUN initialization")
        self.add()
        with mock.patch.object(cli,"resolve_ipv4",side_effect=ValueError("synthetic-password")):
            with self.assertRaisesRegex(ValueError,"Invalid or unresolved proxy endpoint") as caught:
                cli.check_endpoints("provider/one", cli.profiles())
        self.assertNotIn("synthetic-password",str(caught.exception))

    def test_native_batch_unique_tags_and_size_limit(self):
        entries = [(str(i), {"type":"vless","server":"node.example","server_port":443,
                            "uuid":UUID}) for i in range(130)]
        configs = []
        def check(argv, **kwargs):
            cfg = json.loads(Path(argv[-1]).read_text())
            configs.append(cfg)
            self.assertLessEqual(len(json.dumps(cfg).encode()),sub.MAX_SCHEMA_BATCH_BYTES)
            self.assertEqual(cfg["route"]["final"],"tunnel")
            self.assertEqual(len({x["tag"] for x in cfg["outbounds"]}),len(cfg["outbounds"]))
            return mock.Mock(returncode=0)
        self.check.side_effect = check
        sub.validate_profiles(entries,contract)
        self.assertEqual([len(c["outbounds"]) for c in configs],[64,64,2])
        self.assertEqual(sum(len(c["outbounds"]) for c in configs),130)

    def test_parent_reports_manager_snapshot_change_without_raw_log(self):
        self.add()
        runtime = self.root/"runtime"
        runtime.mkdir(mode=0o700)
        name = "provider/one"
        captured = cli.profiles()[name][1]
        with mock.patch.dict(os.environ,{"XDG_RUNTIME_DIR":str(runtime)}):
            _, _, log = cli.session_paths(name)
            log.write_text("vpn-route: sing-box TUN initialization timed out\n")
            def launch(*args, **kwargs):
                kwargs["stdout"].write(b"native synthetic-password\nvpn-route: Profile changed during tunnel startup\n")
                kwargs["stdout"].flush()
                return mock.Mock(poll=lambda:1)
            with mock.patch.object(cli,"connect_manager",side_effect=FileNotFoundError), \
                 mock.patch.object(cli.subprocess,"Popen",side_effect=launch), \
                 self.assertRaisesRegex(ValueError,"Profile changed during tunnel startup") as caught:
                cli.ensure_manager(name,"proxy",captured)
            self.assertNotIn("synthetic-password",str(caught.exception))
            self.assertNotIn("initialization timed out",str(caught.exception))

    def test_cli_process_interleavings(self):
        ctx = multiprocessing.get_context("fork")
        def worker(action, name, feed, *, released=False):
            entered, release, started = ctx.Event(), ctx.Event(), ctx.Event()
            if released:
                release.set()
            result = ctx.Queue()
            process = ctx.Process(target=cli_process, args=(action,name,feed,entered,release,started,result))
            process.start()
            return process, entered, release, started, result

        for first, second, before_exists, expected, final_exists in (
                ("add","add",False,(0,1),True),
                ("update","update",True,(0,0),True),
                ("update","remove",True,(0,0),False),
                ("remove","add",True,(0,0),True)):
            with self.subTest(first=first,second=second):
                if "provider" in self.store.names():
                    self.assertEqual(self.invoke("remove","provider")[0],0)
                self.fetch.return_value = FEED
                if before_exists:
                    self.add()
                old = self.store.load("provider") if before_exists else None
                feed1 = FEED.replace(b"one.example",b"first.example")
                feed2 = FEED.replace(b"one.example",b"second.example")
                a = worker(first,"provider",feed1)
                b = None
                c = None
                try:
                    self.assertTrue(a[1].wait(5))
                    b = worker(second,"provider",feed2,released=True)
                    self.assertTrue(b[3].wait(5))
                    # An independent subscription publishes while A is holding its lock.
                    if "independent" in self.store.names():
                        self.assertEqual(self.invoke("remove","independent")[0],0)
                    c = worker("add","independent",FEED,released=True)
                    self.assertTrue(c[1].wait(5))
                    self.assertEqual(c[4].get(timeout=5)[0],0)
                    self.assertFalse(b[1].is_set())
                    if old is not None:
                        self.assertEqual(self.store.load("provider"),old)
                    else:
                        self.assertNotIn("provider",self.store.names())
                    a[2].set()
                    self.assertEqual((a[4].get(timeout=5)[0],b[4].get(timeout=5)[0]),expected)
                    self.assertEqual("provider" in self.store.names(),final_exists)
                    if final_exists:
                        actual = next(e["outbound"]["server"] for e in self.store.load("provider")["profiles"].values()
                                      if e["outbound"]["type"]=="vless")
                        self.assertEqual(actual, "first.example" if second=="add" and first=="add" else "second.example")
                finally:
                    a[2].set()
                    for item in (a,b,c):
                        if item:
                            item[2].set()
                            item[0].join(5)
                            if item[0].is_alive():
                                item[0].kill()
                                item[0].join()
                            item[4].close()

    def test_manual_collision_and_local_management(self):
        folder = self.profiles / "proxy" / "provider"
        folder.mkdir()
        manual = folder / "one.json"
        manual.write_text('{"manual": true}')
        self.assertEqual(self.invoke("add", "provider", "--url-stdin", url=URL)[0], 1)
        self.assertEqual(manual.read_text(), '{"manual": true}')
        manual.unlink()
        self.add()
        manual.write_text("{}")
        with self.assertRaisesRegex(ValueError, "Duplicate profile"):
            cli.profiles()
        self.assertEqual(self.invoke("list")[0], 0)
        self.assertIn("provider", [r[1] for r in cli.completion_suggestions(["subscription", "remove"])])
        self.assertEqual(self.invoke("remove", "provider")[0], 0)
        self.assertEqual(manual.read_text(), "{}")

    def test_composite_same_subscription_snapshot_survives_update_and_remove(self):
        self.add()
        policy = {"version": 1, "connections": {"default": "provider/one", "work": "provider/two"},
                  "routing": {"default": "default", "rules": [{"via": "work", "destinations": ["10.0.0.0/8"]}]},
                  "dns": {"default_servers": ["8.8.8.8"], "rules": [
                      {"via": "work", "suffixes": ["internal.example"], "servers": ["10.0.0.53"]}]}}
        path = self.profiles / "routes" / "combo.json"
        path.write_text(json.dumps(policy))
        entries = cli.profiles()
        snapshot = cli.capture_profile("composite", path, entries)
        digest = cli.profile_digest(snapshot)
        self.fetch.return_value = FEED.replace(b"one.example", b"new.example")
        self.assertEqual(self.invoke("update", "provider")[0], 0)
        with self.assertRaisesRegex(ValueError, "Missing"):
            cli.profile_digest(path)
        self.assertEqual(self.invoke("remove", "provider")[0], 0)
        work = self.root / "compiled"
        work.mkdir()
        _, plan = cli.composite_module().compile_policy(snapshot, snapshot.dependencies, work,
                    lambda host: {"one.example": "192.0.2.1", "two.example": "192.0.2.2"}[host],
                    adapters={"proxy": cli.compile_composite_proxy})
        self.assertEqual(plan["connections"]["default"]["endpoint"], "192.0.2.1")
        self.assertEqual(cli.profile_digest(snapshot), digest)
        with self.assertRaisesRegex(ValueError, "Missing"):
            cli.profile_digest(path)

    def test_managed_composite_pairings_and_roles(self):
        self.add()
        wg = """[Interface]
PrivateKey = synthetic
Address = 10.10.0.2/32
[Peer]
PublicKey = synthetic
Endpoint = wg.example:51820
AllowedIPs = 0.0.0.0/0
"""
        (self.profiles/"wireguard").mkdir()
        (self.profiles/"wireguard"/"wg.conf").write_text(wg)
        (self.profiles/"amneziawg").mkdir()
        awg = wg.replace("Address = 10.10.0.2/32", """Address = 10.12.0.2/32
Jc = 4
Jmin = 50
Jmax = 1000
S1 = 15
S2 = 15
H1 = 123456
H2 = 234567
H3 = 345678
H4 = 456789""").replace("wg.example","awg.example")
        (self.profiles/"amneziawg"/"awg.conf").write_text(awg)
        (self.profiles/"proxy"/"manual.json").write_text(json.dumps({
            "type":"trojan","server":"manual.example","server_port":443,
            "password":"manual-synthetic","tls":{"enabled":True}}))
        endpoints = {"one.example":"192.0.2.1","two.example":"192.0.2.2",
                     "wg.example":"192.0.2.3","awg.example":"192.0.2.4","manual.example":"192.0.2.5"}
        def awg_adapter(path, target, resolver):
            return cli.read_amneziawg(path, target.parent, resolver=resolver, require_full_tunnel=False,
                                     config_name=target.name, metadata_name=target.stem+".meta.json", details=True)
        for other, kind in (("wg","wireguard"),("awg","amneziawg"),("manual","proxy"),("provider/two","proxy")):
            for role in ("default","split"):
                with self.subTest(other=other,managed_role=role):
                    opposite = "split" if role=="default" else "default"
                    policy = {"version":1,"connections":{role:"provider/one",opposite:other},
                              "routing":{"default":"default","rules":[{"via":"split","destinations":["10.20.0.0/16"]}]},
                              "dns":{"default_servers":["8.8.8.8"],"rules":[
                                  {"via":"split","suffixes":["internal.example"],"servers":["10.20.0.53"]}]}}
                    file = self.profiles/"routes"/"combo.json"
                    file.write_text(json.dumps(policy))
                    capture = cli.capture_profile("composite",file,cli.profiles())
                    work = Path(tempfile.mkdtemp(dir=self.root))
                    _, plan = cli.composite_module().compile_policy(capture,capture.dependencies,work,
                        endpoints.__getitem__,adapters={"proxy":cli.compile_composite_proxy,"amneziawg":awg_adapter})
                    self.assertEqual(plan["connections"][role]["kind"],"proxy")
                    self.assertEqual(plan["connections"][role]["endpoint"],"192.0.2.1")
                    self.assertEqual(plan["connections"][opposite]["kind"],kind)
                    self.assertEqual(plan["connections"][role]["allowed"],["0.0.0.0/0"])
                    self.assertEqual(cli.profile_digest(capture),cli.profile_digest(file))

    def test_safe_stdin_hidden_prompt_and_invalid_arguments(self):
        with mock.patch.object(sub.getpass, "getpass", return_value=URL):
            self.assertEqual(self.invoke("add", "provider")[0], 0)
        self.assertEqual(self.invoke("add", "other", "--url-stdin", url=URL+"\nextra")[0], 1)
        out = io.StringIO()
        with contextlib.redirect_stderr(out), self.assertRaises(SystemExit):
            cli.main(["subscription", "add", "other", URL])
        self.assertNotIn(URL, out.getvalue())

    def test_shared_manager_lives_after_update_and_remove(self):
        self.add()
        runtime = self.root / "runtime"
        runtime.mkdir(mode=0o700)
        name = "provider/one"
        snapshot = cli.profiles()[name][1]
        digest = cli.profile_digest(snapshot)
        entered, exited = threading.Event(), threading.Event()
        errors = []

        @contextlib.contextmanager
        def tunnel(profile, kind, captured, owner):
            self.assertEqual(cli.profile_digest(captured), digest)
            self.assertEqual(captured.read_bytes(), snapshot.read_bytes())
            entered.set()
            try:
                yield {"namespace":"vo_vrabc123-u"+str(os.getuid()), "profile":profile,
                       "kind":kind, "protocol":"vless", "ip":"192.0.2.1",
                       "port":443, "network":"tcp"}
            finally:
                exited.set()

        def run_manager():
            try:
                cli.manager_main(name, digest)
            except BaseException as exc:
                errors.append(exc)

        with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR":str(runtime),
                                          "VPN_ROUTE_SHARED_IDLE_SECONDS":"10"}), \
             mock.patch.object(cli, "tunnel_session", side_effect=tunnel):
            thread = threading.Thread(target=run_manager, daemon=True)
            thread.start()
            self.assertTrue(entered.wait(2))
            path, _, _ = cli.session_paths(name)
            conn = None
            try:
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    try:
                        conn, data = cli.connect_manager(path)
                        break
                    except (OSError, ConnectionError):
                        time.sleep(.01)
                self.assertIsNotNone(conn)
                self.assertEqual(data["digest"], digest)
                self.assertEqual(self.invoke("update","provider")[0],0)
                same, data2 = cli.ensure_manager(name,"proxy",cli.profiles()[name][1])
                self.assertEqual(data2["digest"],digest)
                same.close()
                self.fetch.return_value = FEED.replace(UUID.encode(), b"22222222-2222-4222-8222-222222222222")
                self.assertEqual(self.invoke("update", "provider")[0], 0)
                with self.assertRaisesRegex(ValueError, "changed"):
                    cli.ensure_manager(name, "proxy", cli.profiles()[name][1])
                self.fetch.return_value = self.fetch.return_value.replace(b"one.example",b"new.example")
                self.assertEqual(self.invoke("update","provider")[0],0)
                self.assertNotIn(name,cli.profiles())
                self.assertFalse(exited.is_set())
                self.assertEqual(self.invoke("remove", "provider")[0], 0)
                self.assertFalse(exited.is_set())
                with mock.patch.object(cli, "namespace_exists", return_value=True):
                    self.assertTrue(any(x["profile"] == name for x in cli.shared_status()))
                with self.assertRaisesRegex(ValueError, "Unknown"):
                    cli.run([name, "--", "echo"])
                self.add()
                with self.assertRaisesRegex(ValueError,"changed"):
                    cli.ensure_manager(name,"proxy",cli.profiles()[name][1])
                self.assertEqual(self.invoke("remove","provider")[0],0)
                conn.close()
                conn = None
                # A close and control handshake can be processed in either order.
                stop_deadline = time.monotonic() + 2
                while True:
                    try:
                        self.assertEqual(cli.stop_shared(name),0)
                        break
                    except ValueError as exc:
                        if "Other applications" not in str(exc) or time.monotonic() >= stop_deadline:
                            raise
                        time.sleep(.01)
            finally:
                if conn is not None:
                    conn.close()
                thread.join(3)
            self.assertTrue(exited.is_set())
            self.assertEqual(errors, [])

    def test_managed_isolated_compiles_captured_profile_and_survives_remove(self):
        self.add()
        runtime = self.root/"runtime"
        runtime.mkdir(mode=0o700)
        work = self.root/"compiled"
        work.mkdir()
        name = "provider/one"
        snapshot = cli.profiles()[name][1]
        digest = cli.profile_digest(snapshot)
        exited = []
        @contextlib.contextmanager
        def tunnel(profile, kind, captured, owner):
            self.assertEqual(cli.profile_digest(captured),digest)
            # Update after the caller captured the snapshot, before actual compilation.
            self.fetch.return_value = FEED.replace(b"one.example",b"new.example")
            self.assertEqual(self.invoke("update","provider")[0],0)
            file, ip, port, network, _ = cli.read_proxy(captured, work)
            compiled = file.read_bytes()
            self.assertEqual(ip,"192.0.2.1")
            self.assertEqual(json.loads(compiled)["outbounds"][0]["tls"]["server_name"],"one.example")
            yield {"namespace":"vo_vrabc123-u"+str(os.getuid()),"profile":profile,
                   "kind":kind,"protocol":"vless","ip":ip,"port":port,"network":network}
            self.assertEqual(file.read_bytes(),compiled)
            exited.append(True)

        def application(namespace, argv, **kwargs):
            self.assertEqual(self.invoke("remove","provider")[0],0)
            self.assertNotIn(name,cli.profiles())
            self.assertTrue(any(x["profile"]==name for x in cli.isolated_status()))
            return 17

        with mock.patch.dict(os.environ,{"XDG_RUNTIME_DIR":str(runtime)}), \
             mock.patch.object(cli,"resolve_ipv4",side_effect=lambda host: {"one.example":"192.0.2.1",
                                                                        "new.example":"192.0.2.9"}[host]), \
             mock.patch.object(cli,"namespace_exists",return_value=True), \
             mock.patch.object(cli,"tunnel_session",side_effect=tunnel), \
             mock.patch.object(cli,"run_user_application",side_effect=application):
            self.assertEqual(cli.run(["--isolated",name,"--","echo"]),17)
            self.assertEqual(exited,[True])
            self.assertEqual(cli.isolated_status(),[])

    def test_group_check_keeps_managed_and_composite_snapshots_across_update_and_remove(self):
        self.add()
        routes = self.profiles / "routes" / "provider"
        routes.mkdir()
        (routes / "split.json").write_text(json.dumps({
            "version": 1, "connections": {"default": "provider/one", "work": "provider/two"}}))
        catalog = cli.profiles()
        targets = ["provider/one", "provider/split", "provider/two"]
        expected = {}
        for name in targets:
            kind, source = catalog[name]
            expected[name] = cli.profile_digest(cli.capture_profile(kind, source, catalog))
        observed = []

        @contextlib.contextmanager
        def tunnel(name, kind, captured, owner, **kwargs):
            self.assertEqual(cli.profile_digest(captured), expected[name])
            if kind == "composite":
                self.assertEqual(set(captured.dependencies), {"provider/one", "provider/two"})
                for ref, (_, source) in captured.dependencies.items():
                    self.assertEqual(cli.profile_digest(source), expected[ref])
            observed.append(name)
            yield {"namespace": "fixture"}

        def application(namespace, argv, **kwargs):
            if len(observed) == 1:
                self.fetch.return_value = FEED.replace(b"synthetic-password", b"rotated-password")
                self.assertEqual(self.invoke("update", "provider")[0], 0)
            elif len(observed) == 2:
                self.assertEqual(self.invoke("remove", "provider")[0], 0)
            return 0

        with mock.patch.object(cli, "profiles", wraps=cli.profiles) as discovery, \
             mock.patch.object(cli, "tunnel_session", side_effect=tunnel), \
             mock.patch.object(cli, "isolated_registration", return_value=contextlib.nullcontext()), \
             mock.patch.object(cli, "app_command", side_effect=lambda app, *args, **kwargs: app), \
             mock.patch.object(cli, "run_user_application", side_effect=application):
            self.assertEqual(cli.main(["check", "--group", "provider"]), 0)
        discovery.assert_called_once_with()
        self.assertEqual(observed, targets)
        from check_state import CheckStore
        persisted=CheckStore(self.profiles).read("vpn")
        self.assertEqual(set(persisted),set(targets))
        for name in targets:
            self.assertEqual(persisted[name]["digest"],expected[name])
            self.assertEqual(persisted[name]["kind"],catalog[name][0])
        self.assertNotIn("provider/one", cli.profiles())
        self.assertNotIn("provider/two", cli.profiles())

    def test_explicit_mixed_selection_retains_managed_composite_and_manual_snapshots(self):
        self.add()
        (self.profiles / "wireguard").mkdir()
        manual = self.profiles / "wireguard" / "wrk.conf"
        manual.write_text("[Peer]\nEndpoint = initial.invalid:51820\n")
        route = self.profiles / "routes" / "split.json"
        route.write_text(json.dumps({"version": 1, "connections":
                                    {"work": "wrk", "personal": "provider/two"}}))
        initial = cli.profiles()
        managed = cli.profile_digest(initial["provider/two"][1])
        seen = {}
        @contextlib.contextmanager
        def tunnel(name, kind, captured, owner, **kwargs):
            seen[name] = cli.profile_digest(captured)
            if name == "provider/one":
                self.fetch.return_value = FEED.replace(b"synthetic-password", b"rotated-password")
                self.assertEqual(self.invoke("update", "provider")[0], 0)
                manual.write_text("[Peer]\nEndpoint = changed.invalid:51820\n")
            elif name == "split":
                self.assertEqual(cli.profile_digest(captured.dependencies["provider/two"][1]), managed)
                self.assertEqual(cli.profile_digest(captured.dependencies["wrk"][1]),
                                 cli.profile_digest(cli.capture_bytes(manual)))
                self.assertEqual(self.invoke("remove", "provider")[0], 0)
            yield {"namespace": "fixture"}
        with mock.patch.object(cli, "profiles", wraps=cli.profiles) as discover, \
             mock.patch.object(cli, "tunnel_session", side_effect=tunnel), \
             mock.patch.object(cli, "isolated_registration", return_value=contextlib.nullcontext()), \
             mock.patch.object(cli, "app_command", side_effect=lambda app, *args, **kwargs: app), \
             mock.patch.object(cli, "run_user_application", return_value=0):
            self.assertEqual(cli.main(["check", "--target", "provider/one", "--target", "split",
                                       "--target", "provider/two", "--target", "wrk"]), 0)
        discover.assert_called_once_with()
        self.assertEqual(list(seen), ["provider/one", "split", "provider/two", "wrk"])
        self.assertEqual(seen["provider/two"], managed)
        self.assertEqual(seen["wrk"], cli.profile_digest(cli.capture_bytes(manual)))
        from check_state import CheckStore
        self.assertEqual({k:v["digest"] for k,v in CheckStore(self.profiles).read("vpn").items()}, seen)

    def test_manager_rejects_changed_snapshot_before_tunnel(self):
        self.add()
        name = "provider/one"
        digest = cli.profile_digest(cli.profiles()[name][1])
        self.fetch.return_value = FEED.replace(UUID.encode(),b"22222222-2222-4222-8222-222222222222")
        self.assertEqual(self.invoke("update", "provider")[0], 0)
        with mock.patch.object(cli, "tunnel_session") as tunnel, \
             self.assertRaisesRegex(ValueError, "changed during"):
            cli.manager_main(name, digest)
        tunnel.assert_not_called()
        self.fetch.return_value=self.fetch.return_value.replace(b"one.example",b"new.example")
        self.assertEqual(self.invoke("update","provider")[0],0)
        with mock.patch.object(cli,"tunnel_session") as tunnel, \
             self.assertRaisesRegex(ValueError,"disappeared during"):
            cli.manager_main(name,digest)
        tunnel.assert_not_called()

    def test_profile_named_subscription_still_runs_explicitly(self):
        (self.profiles / "proxy" / "subscription.json").write_text("{}")
        class Conn:
            def close(self): pass
            def recv(self, *args): raise BlockingIOError
        with mock.patch.object(cli, "ensure_manager", return_value=(Conn(), {"namespace":"test"})), \
             mock.patch.object(cli, "run_user_application", return_value=42) as run:
            self.assertEqual(cli.main(["run", "subscription", "--", "echo", "--help"]), 42)
            run.assert_called_once_with("test", ["echo", "--help"])


if __name__ == "__main__":
    unittest.main()
