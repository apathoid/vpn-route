"""Rootless filesystem fixtures for the C02 state publication boundary."""
import json
import multiprocessing
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from subscription_state import SubscriptionStore, StateError, DurabilityError


def document(password="synthetic"):
    return {
        "version": 1, "url": "https://example.invalid/sub",
        "user_agent": None, "last_attempt_at": None, "last_success_at": None,
        "last_result": "success",
        "profiles": {"node": {"identity": ["node", "trojan"],
                               "outbound": {"type": "trojan", "server": "example.invalid",
                                            "server_port": 443, "password": password}}},
    }


def acquire(profile_dir, name, started, acquired):
    started.set()
    with SubscriptionStore(profile_dir).writer(name):
        acquired.set()


def interrupt(profile_dir):
    with SubscriptionStore(profile_dir).writer("provider") as writer:
        with patch("subscription_state.os.replace", side_effect=lambda *a, **k: os._exit(23)):
            writer.publish(document("replacement"))


class TestSubscriptionState(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        env = patch.dict(os.environ, {"XDG_STATE_HOME": str(self.root / "state")})
        env.start()
        self.addCleanup(env.stop)
        self.profile_dir = self.root / "profiles"
        self.profile_dir.mkdir()
        self.store = SubscriptionStore(self.profile_dir)
        self.state_path = (self.root / "state" / "vpn-route" / "subscriptions"
                           / self.store.scope / "provider.json")

    def publish(self, value=None):
        with self.store.writer("provider") as writer:
            writer.publish(document() if value is None else value)

    def test_roundtrip_private_files_and_scopes(self):
        self.assertEqual(self.store.names(), [])
        self.assertFalse((self.root / "state").exists())
        self.publish()
        self.assertEqual(self.store.names(), ["provider"])
        self.assertEqual(self.store.load("provider"), document())
        for path in (self.state_path, self.state_path.parent / "locks" / "provider.lock"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        for directory in (self.state_path.parent, self.state_path.parent / "locks"):
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        alias = self.root / "alias"
        alias.symlink_to(self.profile_dir, target_is_directory=True)
        self.assertEqual(SubscriptionStore(alias).load("provider"), document())
        self.assertEqual(SubscriptionStore(self.root / "other").names(), [])

    def test_versioned_identity_validation(self):
        from subscription_state import _encode, _decode
        for version in (1,2):
            good=document()
            good["version"]=version
            entry=good["profiles"]["node"]
            if version==2:
                entry["identity"] += ["example.invalid","443"]
            self.assertEqual(_decode(_encode(good)),good)
            unlabeled=json.loads(json.dumps(good))
            unlabeled["profiles"]["node"]["identity"]=["trojan","example.invalid","443"]
            self.assertEqual(_decode(_encode(unlabeled)),unlabeled)
            for invalid in (["node"],["node","vless"],["node","trojan","other.invalid","443"],
                            ["node","trojan","example.invalid","0443"],["","trojan","example.invalid","443"],
                            ["trojan","other.invalid","443"],["trojan","example.invalid",443],
                            ["node","trojan"] if version==2 else ["node","trojan","example.invalid","443"]):
                bad=json.loads(json.dumps(good))
                bad["profiles"]["node"]["identity"]=invalid
                with self.subTest(version=version,identity=invalid),self.assertRaisesRegex(StateError,"Invalid stored proxy identity"):
                    _encode(bad)
            duplicate=json.loads(json.dumps(good))
            duplicate["profiles"]["other"]=duplicate["profiles"]["node"]
            with self.assertRaisesRegex(StateError,"Duplicate stored proxy identity"):
                _encode(duplicate)
            self.publish(good)
            self.assertEqual(self.store.load("provider"),good)
        for version in (0,3,True,"2"):
            with self.assertRaises(StateError):
                _encode(dict(document(),version=version))

    def test_remove_preserves_lock_inode_and_open_reader(self):
        self.publish()
        lock = self.state_path.parent / "locks" / "provider.lock"
        inode = lock.stat().st_ino
        with self.state_path.open("rb") as reader:
            with self.store.writer("provider") as writer:
                writer.remove()
            self.assertEqual(json.load(reader), document())
        self.assertEqual(self.store.names(), [])
        self.publish(document("new"))
        self.assertEqual(lock.stat().st_ino, inode)
        self.assertEqual(self.store.load("provider"), document("new"))

    def test_atomic_update_and_reader_on_old_inode(self):
        self.publish()
        # Force publication between the reader's open and fstat.
        import subscription_state
        original = subscription_state._check_file
        triggered = False

        def check(fd, *, reader=False):
            nonlocal triggered
            if reader and not triggered:
                triggered = True
                self.publish(document("new"))
            return original(fd, reader=reader)

        with patch("subscription_state._check_file", side_effect=check):
            self.assertEqual(self.store.load("provider"), document())
        self.assertEqual(self.store.load("provider"), document("new"))

    def test_failure_before_replace_preserves_old_document(self):
        self.publish()
        with patch("subscription_state.os.replace", side_effect=OSError("failure")):
            with self.assertRaises(OSError):
                self.publish(document("new"))
        self.assertEqual(self.store.load("provider"), document())
        self.assertEqual(list(self.state_path.parent.glob(".stage-*")), [])

    def test_after_replace_durability_failure_reports_commit(self):
        self.publish()
        with patch("subscription_state._sync_directory",
                   side_effect=DurabilityError("State changed")):
            with self.assertRaises(DurabilityError):
                self.publish(document("new"))
        self.assertEqual(self.store.load("provider"), document("new"))

    def test_interrupted_writer_leaves_last_good_and_unlocks(self):
        self.publish()
        ctx = multiprocessing.get_context("fork")
        proc = ctx.Process(target=interrupt, args=(self.profile_dir,))
        proc.start()
        proc.join(5)
        if proc.is_alive():
            proc.kill()
            proc.join()
            self.fail("writer did not terminate")
        self.assertEqual(proc.exitcode, 23)
        self.assertEqual(self.store.load("provider"), document())
        self.assertEqual(len(list(self.state_path.parent.glob(".stage-*"))), 1)
        self.publish(document("next"))
        self.assertEqual(self.store.load("provider"), document("next"))
        self.assertEqual(list(self.state_path.parent.glob(".stage-*")), [])

    def test_same_writer_serialized_other_provider_and_reader_independent(self):
        self.publish()
        # Use spawn instead of fork for lock contention: a forked child would
        # inherit the parent's open locked file description.
        ctx = multiprocessing.get_context("spawn")
        same_started, same_acquired = ctx.Event(), ctx.Event()
        other_started, other_acquired = ctx.Event(), ctx.Event()
        same = ctx.Process(target=acquire, args=(self.profile_dir, "provider", same_started, same_acquired))
        other = ctx.Process(target=acquire, args=(self.profile_dir, "other", other_started, other_acquired))
        try:
            with self.store.writer("provider"):
                same.start()
                other.start()
                self.assertTrue(same_started.wait(5))
                self.assertTrue(other_started.wait(5))
                self.assertTrue(other_acquired.wait(5))
                self.assertFalse(same_acquired.wait(0.1))
                self.assertEqual(self.store.load("provider"), document())
            self.assertTrue(same_acquired.wait(5))
        finally:
            for proc in (same, other):
                if proc.pid is not None:
                    proc.join(5)
                    if proc.is_alive():
                        proc.kill()
                        proc.join()
        self.assertEqual(same.exitcode, 0)
        self.assertEqual(other.exitcode, 0)

    def test_corruption_and_safe_removal(self):
        self.publish()
        self.state_path.write_text('{"version":1,"version":1}', encoding="utf-8")
        with self.assertRaises(StateError):
            self.store.load("provider")
        with self.assertRaises(StateError):
            self.publish()
        with self.store.writer("other") as writer:
            writer.publish(document())
        self.assertEqual(self.store.load("other"), document())
        self.assertEqual(self.store.names(), ["other", "provider"])
        with self.store.writer("provider") as writer:
            writer.remove()
        self.assertEqual(self.store.names(), ["other"])

    def test_bad_name_symlink_and_insecure_mode(self):
        for name in ("../escape", "/absolute", "a/b", "-option", "a\x1b", ""):
            with self.assertRaises(StateError):
                with self.store.writer(name):
                    self.fail("invalid writer")
        self.publish()
        self.state_path.chmod(0o644)
        with self.assertRaises(StateError):
            self.store.load("provider")
        self.state_path.unlink()
        victim = self.root / "victim"
        victim.write_text("untouched", encoding="utf-8")
        self.state_path.symlink_to(victim)
        with self.assertRaises(OSError):
            self.store.load("provider")
        with self.assertRaises(OSError):
            self.publish()
        self.assertEqual(victim.read_text(encoding="utf-8"), "untouched")

    def test_symlinked_state_directory_rejected(self):
        other = self.root / "elsewhere"
        other.mkdir(mode=0o700)
        (self.root / "state").symlink_to(other, target_is_directory=True)
        with self.assertRaises(OSError):
            self.publish()
        self.assertEqual(list(other.iterdir()), [])
