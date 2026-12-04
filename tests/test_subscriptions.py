"""C02 integration tests, with synthetic feeds and no actual VPN or sudo."""
import contextlib
import importlib.util
import io
import json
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
        self.fetch.return_value = FEED.replace(b"one.example", b"new.example").replace(
            UUID.encode(), b"22222222-2222-4222-8222-222222222222") + \
            b"trojan://different@three.example:443?security=tls#one\n"
        self.assertEqual(self.invoke("update", "provider")[0], 0)
        after = self.store.load("provider")["profiles"]
        self.assertEqual(after["one"]["identity"], before["one"]["identity"])
        self.assertEqual(after["one"]["outbound"]["server"], "new.example")
        self.assertEqual(len(after), 3)
        self.fetch.return_value += self.fetch.return_value.splitlines()[0] + b"\n"
        self.assertEqual(self.invoke("update", "provider")[0], 1)
        self.assertEqual(self.store.load("provider")["profiles"], after)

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
        self.assertNotEqual(cli.profile_digest(path), digest)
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
                                          "VPN_ROUTE_SHARED_IDLE_SECONDS":"0.3"}), \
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
                self.fetch.return_value = FEED.replace(b"one.example", b"new.example")
                self.assertEqual(self.invoke("update", "provider")[0], 0)
                with self.assertRaisesRegex(ValueError, "changed"):
                    cli.ensure_manager(name, "proxy", cli.profiles()[name][1])
                self.assertEqual(self.invoke("remove", "provider")[0], 0)
                self.assertFalse(exited.is_set())
                with mock.patch.object(cli, "namespace_exists", return_value=True):
                    self.assertTrue(any(x["profile"] == name for x in cli.shared_status()))
                with self.assertRaisesRegex(ValueError, "Unknown"):
                    cli.run([name, "--", "echo"])
            finally:
                if conn is not None:
                    conn.close()
                thread.join(3)
            self.assertTrue(exited.is_set())
            self.assertEqual(errors, [])

    def test_manager_rejects_changed_snapshot_before_tunnel(self):
        self.add()
        name = "provider/one"
        digest = cli.profile_digest(cli.profiles()[name][1])
        self.fetch.return_value = FEED.replace(b"one.example", b"new.example")
        self.assertEqual(self.invoke("update", "provider")[0], 0)
        with mock.patch.object(cli, "tunnel_session") as tunnel, \
             self.assertRaisesRegex(ValueError, "changed during"):
            cli.manager_main(name, digest)
        tunnel.assert_not_called()

    def test_profile_named_subscription_still_runs_explicitly(self):
        (self.profiles / "proxy" / "subscription.json").write_text("{}")
        class Conn:
            def close(self): pass
        with mock.patch.object(cli, "ensure_manager", return_value=(Conn(), {"namespace":"test"})), \
             mock.patch.object(cli, "run_user_application", return_value=42) as run:
            self.assertEqual(cli.main(["run", "subscription", "--", "echo", "--help"]), 42)
            run.assert_called_once_with("test", ["echo", "--help"])


if __name__ == "__main__":
    unittest.main()
