"""Rootless check-state tests. No network or privileges."""
import multiprocessing
import signal
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from check_state import CheckStore, CheckStateError


def save(store, name, check_type, run, code=0):
    return store.save(name, check_type, run, kind="proxy",
                      completed_at="2026-01-01T00:00:00+00:00",
                      duration_ms=25, exit_code=code, digest="a" * 64,
                      timeout_seconds=10,
                      mode="isolated" if check_type == "vpn" else None,
                      custom_url=False if check_type == "vpn" else None)


def writer(profile_dir, ready, proceed, queue):
    store = CheckStore(profile_dir)
    token = store.reset(["overlap", "old-only"], "vpn")
    ready.set()
    if not proceed.wait(10):
        raise RuntimeError("Barrier timeout")
    queue.put((save(store, "overlap", "vpn", token),
               save(store, "old-only", "vpn", token)))


def initial_writer(profile_dir, name, ready, proceed, queue):
    store = CheckStore(profile_dir)
    ready.set()
    if not proceed.wait(10):
        raise RuntimeError("Barrier timeout")
    token = store.reset([name], "vpn")
    queue.put(save(store, name, "vpn", token))


def crash_writer(path, phase, ready):
    # Force dirty pages to spill before SIGKILL so recovery must handle a
    # genuine hot rollback journal, not merely discard an in-memory update.
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA cache_size=1")
    conn.execute("BEGIN IMMEDIATE")
    if phase == "reset":
        conn.execute("UPDATE results SET run_id='interrupted', kind=NULL, outcome=NULL,"
                     " completed_at=NULL, duration_ms=NULL, exit_code=NULL, reason=NULL,"
                     " digest=NULL, timeout_seconds=NULL, mode=NULL, custom_url=NULL")
    else:
        conn.execute("UPDATE results SET completed_at='2026-02-01T00:00:00+00:00' WHERE profile_name='a'")
    # Synthetic large transaction uses existing rows, not a new table.
    for i in range(500):
        conn.execute("INSERT INTO results(profile_name,check_type,run_id) VALUES(?,?,?)",
                     (f"interrupted-{i}", "vpn", "interrupted"))
    if phase == "committed":
        conn.commit()
    ready.set()
    signal.pause()


class CheckStateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        env = patch.dict(os.environ, {"XDG_STATE_HOME": str(self.root / "state")})
        env.start()
        self.addCleanup(env.stop)
        self.profile_dir = self.root / "profiles"
        self.profile_dir.mkdir()
        self.store = CheckStore(self.profile_dir)
        self.path = self.root / "state" / "vpn-route" / "checks" / self.store.scope / "results.sqlite3"

    def test_missing_read_is_offline_and_does_not_create(self):
        self.assertEqual(self.store.read("vpn"), {})
        self.assertFalse((self.root / "state").exists())

    def test_reset_incremental_and_independent_check_types(self):
        old = self.store.reset(["a", "b", "c"], "vpn")
        for name in ("a", "b", "c"):
            self.assertTrue(save(self.store, name, "vpn", old))
        icmp = self.store.reset(["a"], "icmp")
        self.assertTrue(save(self.store, "a", "icmp", icmp))
        current = self.store.reset(["a", "b"], "vpn")
        self.assertEqual(set(self.store.read("vpn")), {"c"})
        self.assertFalse(save(self.store, "a", "vpn", old))
        self.assertTrue(save(self.store, "a", "vpn", current, 22))
        rows = self.store.read("vpn")
        self.assertEqual(set(rows), {"a", "c"})
        self.assertEqual(rows["a"]["outcome"], "FAIL")
        self.assertEqual(rows["a"]["exit_code"], 22)
        self.assertEqual(rows["a"]["digest"], "a" * 64)
        self.assertEqual(self.store.read("icmp")["a"]["outcome"], "PASS")
        self.assertIsNone(self.store.read("icmp")["a"]["mode"])
        with sqlite3.connect(self.path) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM results").fetchone()[0], 4)
            self.assertEqual(conn.execute("SELECT outcome FROM results WHERE profile_name='b'").fetchone()[0], None)

    def test_scope_and_private_files(self):
        token = self.store.reset(["a"], "vpn")
        self.assertTrue(save(self.store, "a", "vpn", token))
        for path in (self.path.parent, self.path.parent.parent, self.path.parent.parent.parent):
            self.assertEqual(path.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        alias = self.root / "alias"
        alias.symlink_to(self.profile_dir, target_is_directory=True)
        self.assertEqual(CheckStore(alias).read("vpn"), self.store.read("vpn"))
        self.assertEqual(CheckStore(self.root / "other").read("vpn"), {})
        old_bytes = self.path.read_bytes()
        old_mtime = self.path.stat().st_mtime_ns
        self.store.read("vpn")
        self.assertEqual(self.path.read_bytes(), old_bytes)
        self.assertEqual(self.path.stat().st_mtime_ns, old_mtime)

    def test_existing_corrupt_or_incompatible_db_not_replaced(self):
        self.store.reset(["a"], "vpn")
        for data in (b"", b"not a database"):
            self.path.write_bytes(data)
            with self.assertRaises(CheckStateError):
                self.store.read("vpn")
            with self.assertRaises(CheckStateError):
                self.store.reset(["a"], "vpn")
            self.assertEqual(self.path.read_bytes(), data)

    def test_unsafe_permissions_symlink_and_sidecar(self):
        self.store.reset(["a"], "vpn")
        self.path.chmod(0o644)
        with self.assertRaises(CheckStateError):
            self.store.read("vpn")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o644)
        self.path.chmod(0o600)
        outside = self.root / "outside"
        self.path.rename(outside)
        self.path.symlink_to(outside)
        with self.assertRaises(CheckStateError):
            self.store.reset(["a"], "vpn")
        self.path.unlink()
        outside.rename(self.path)
        sidecar = self.path.with_name(self.path.name + "-journal")
        sidecar.symlink_to(outside)
        with self.assertRaises(CheckStateError):
            self.store.reset(["a"], "vpn")

    def test_larger_than_sql_parameter_limit(self):
        names = [f"g/{index}" for index in range(1200)]
        token = self.store.reset(names, "vpn")
        self.assertTrue(save(self.store, names[-1], "vpn", token))
        self.assertEqual(set(self.store.read("vpn")), {names[-1]})

    def test_overlapping_processes_last_reset_wins(self):
        ctx = multiprocessing.get_context("spawn")
        ready, proceed, queue = ctx.Event(), ctx.Event(), ctx.Queue()
        child = ctx.Process(target=writer, args=(self.profile_dir, ready, proceed, queue))
        child.start()
        try:
            self.assertTrue(ready.wait(10))
            token = self.store.reset(["overlap", "new-only"], "vpn")
            self.assertTrue(save(self.store, "overlap", "vpn", token, 7))
            self.assertTrue(save(self.store, "new-only", "vpn", token))
            proceed.set()
            self.assertEqual(queue.get(timeout=10), (False, True))
            child.join(10)
            self.assertEqual(child.exitcode, 0)
            rows = self.store.read("vpn")
            self.assertEqual(set(rows), {"overlap", "old-only", "new-only"})
            self.assertEqual(rows["overlap"]["exit_code"], 7)
        finally:
            if child.is_alive():
                child.terminate()
            child.join()
            queue.close()

    def test_concurrent_first_writers(self):
        ctx = multiprocessing.get_context("spawn")
        proceed, queue = ctx.Event(), ctx.Queue()
        ready = [ctx.Event(), ctx.Event()]
        children = [ctx.Process(target=initial_writer,
                                args=(self.profile_dir, str(i), ready[i], proceed, queue))
                    for i in range(2)]
        for child in children:
            child.start()
        try:
            self.assertTrue(all(event.wait(10) for event in ready))
            proceed.set()
            self.assertTrue(queue.get(timeout=10))
            self.assertTrue(queue.get(timeout=10))
            for child in children:
                child.join(10)
                self.assertEqual(child.exitcode, 0)
            self.assertEqual(set(self.store.read("vpn")), {"0", "1"})
        finally:
            for child in children:
                if child.is_alive():
                    child.terminate()
                child.join()
            queue.close()


    def test_invalid_semantic_fields_are_unavailable(self):
        token=self.store.reset(["a"],"vpn")
        self.assertTrue(save(self.store,"a","vpn",token))
        for value in ("not-a-date","2026-01-01T00:00:00","2026-01-01T00:00:00+03:00"):
            with sqlite3.connect(self.path) as conn:
                conn.execute("UPDATE results SET completed_at=?", (value,))
            with self.assertRaises(CheckStateError):
                self.store.read("vpn")
        self.assertTrue(save(self.store,"a","vpn",token))

    def test_killed_writer_native_rollback_and_committed_results(self):
        token=self.store.reset(["a","b"],"vpn")
        self.assertTrue(save(self.store,"a","vpn",token))
        self.assertTrue(save(self.store,"b","vpn",token))
        before=self.store.read("vpn")
        ctx=multiprocessing.get_context("spawn")
        for phase in ("reset","save","committed"):
            with self.subTest(phase=phase):
                ready=ctx.Event()
                child=ctx.Process(target=crash_writer,args=(self.path,phase,ready))
                child.start()
                try:
                    self.assertTrue(ready.wait(8))
                    child.kill()
                    child.join(5)
                    self.assertEqual(child.exitcode,-signal.SIGKILL)
                    if phase != "committed":
                        # SQLite may need a write to recover a hot journal.
                        try:
                            self.assertEqual(self.store.read("vpn"),before)
                        except CheckStateError:
                            pass
                    self.store.reset(["recovery"],"icmp")
                    actual=self.store.read("vpn")
                    if phase == "committed":
                        self.assertEqual(actual["a"]["completed_at"],"2026-02-01T00:00:00+00:00")
                        self.assertEqual(actual["b"],before["b"])
                    else:
                        self.assertEqual(actual,before)
                finally:
                    if child.is_alive():
                        child.kill()
                    child.join()


    def test_legacy_read_only_then_atomic_upgrade_preserves_tokens(self):
        from check_state import _SCHEMA_V1
        self.path.parent.mkdir(parents=True,mode=0o700)
        # All private path components must meet the existing mode contract.
        for directory in (self.path.parent,self.path.parent.parent,self.path.parent.parent.parent):
            directory.chmod(0o700)
        with sqlite3.connect(self.path) as conn:
            conn.execute(_SCHEMA_V1)
            conn.execute("PRAGMA user_version=1")
            conn.execute("INSERT INTO results VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         ("old","vpn","old-token","proxy","PASS","2026-01-01T00:00:00+00:00",
                          1,0,None,"a"*64,10,"shared",0))
            conn.execute("INSERT INTO results(profile_name,check_type,run_id) VALUES('pending','vpn','pending-token')")
        self.path.chmod(0o600)
        before=self.path.read_bytes()
        self.assertEqual(self.store.read("vpn")["old"]["outcome"],"PASS")
        self.assertEqual(self.path.read_bytes(),before)
        token=self.store.reset(["unclassified"],"vpn")
        with sqlite3.connect(self.path) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0],2)
        self.assertTrue(save(self.store,"pending","vpn","pending-token"))
        kwargs=dict(kind=None,completed_at="2026-01-01T00:00:00+00:00",duration_ms=1,
                    digest=None,timeout_seconds=10,mode="isolated",custom_url=False,reason="unknown")
        self.assertTrue(self.store.save("unclassified","vpn",token,exit_code=1,**kwargs))
        rows=self.store.read("vpn")
        self.assertEqual(set(rows),{"old","pending","unclassified"})
        self.assertIsNone(rows["unclassified"]["kind"])
        self.assertIsNone(rows["unclassified"]["digest"])
        self.assertEqual(rows["unclassified"]["outcome"],"FAIL")
        with self.assertRaises(CheckStateError):
            self.store.save("unclassified","vpn",token,exit_code=0,**kwargs)
        with self.assertRaises(CheckStateError):
            self.store.save("unclassified","vpn",token,exit_code=1,**dict(kwargs,digest="b"*64))
        self.assertEqual(self.store.read("vpn"),rows)
