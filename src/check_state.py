"""Private last-check state. No network, runtime admission or history."""
import contextlib
from datetime import datetime, timedelta
import re
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import uuid

from subscription_state import DIR_FLAGS, FILE_FLAGS, _open_component

_FILENAME = "results.sqlite3"
_SCHEMA_V1 = """CREATE TABLE results (
    profile_name TEXT NOT NULL,
    check_type TEXT NOT NULL CHECK (check_type IN ('vpn', 'icmp')),
    run_id TEXT NOT NULL,
    kind TEXT CHECK (kind IN ('wireguard','amneziawg','proxy','composite')),
    outcome TEXT CHECK (outcome IN ('PASS', 'FAIL')),
    completed_at TEXT,
    duration_ms INTEGER,
    exit_code INTEGER,
    reason TEXT CHECK (reason IN ('unknown', 'runtime', 'cleanup', 'timeout')),
    digest TEXT CHECK (digest IS NULL OR (length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*')),
    timeout_seconds INTEGER,
    mode TEXT CHECK (mode IN ('shared', 'isolated')),
    custom_url INTEGER CHECK (custom_url IN (0, 1)),
    PRIMARY KEY (profile_name, check_type),
    CHECK (
        (outcome IS NULL AND kind IS NULL AND completed_at IS NULL
         AND duration_ms IS NULL AND exit_code IS NULL AND reason IS NULL
         AND digest IS NULL AND timeout_seconds IS NULL AND mode IS NULL
         AND custom_url IS NULL)
        OR
        (outcome IS NOT NULL AND kind IS NOT NULL AND completed_at IS NOT NULL
         AND typeof(duration_ms) = 'integer' AND duration_ms >= 0
         AND typeof(exit_code) = 'integer' AND (outcome = 'PASS') = (exit_code = 0)
         AND typeof(timeout_seconds) = 'integer' AND timeout_seconds BETWEEN 1 AND 60
         AND (check_type = 'vpn' AND mode IS NOT NULL AND custom_url IS NOT NULL
              OR check_type = 'icmp' AND mode IS NULL AND custom_url IS NULL))
    )
)"""
# No new columns or backend: an unavailable configuration has no confirmed
# kind or fingerprint, but can have a finalized failed observation.
_SCHEMA = _SCHEMA_V1.replace(
    "outcome IS NOT NULL AND kind IS NOT NULL AND completed_at IS NOT NULL",
    "outcome IS NOT NULL AND (kind IS NOT NULL OR (outcome = 'FAIL' AND digest IS NULL))"
    " AND completed_at IS NOT NULL")
_FIELDS = ("kind", "outcome", "completed_at", "duration_ms", "exit_code",
           "reason", "digest", "timeout_seconds", "mode", "custom_url")


class CheckStateError(ValueError):
    """State unavailable; never expose raw SQLite or filesystem diagnostics."""


def _check_file(directory, name):
    fd = os.open(name, os.O_RDONLY | FILE_FLAGS, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise CheckStateError("Unsafe check state file")
        # A newly initialized DB is briefly linked at two private names while
        # publishing it. Other same-UID mutation is outside this boundary.
    finally:
        os.close(fd)


def _connect(path, mode):
    conn = sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True, timeout=3.0)
    try:
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.row_factory = sqlite3.Row
        return conn
    except BaseException:
        conn.close()
        raise


def _validate(conn):
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version not in (1, 2):
        raise CheckStateError("Unsupported check state schema")
    objects = conn.execute(
        "SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
    ).fetchall()
    if [tuple(row) for row in objects] != [("table", "results", _SCHEMA_V1 if version == 1 else _SCHEMA)]:
        raise CheckStateError("Incompatible check state schema")
    if conn.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise CheckStateError("Unsupported check state journal mode")
    return version


def _upgrade(conn):
    # Existing BEGIN IMMEDIATE owns the migration. Keep rows and reset tokens;
    # all DDL and data movement roll back with the transaction on failure.
    conn.execute("ALTER TABLE results RENAME TO results_v1")
    conn.execute(_SCHEMA)
    conn.execute("INSERT INTO results SELECT * FROM results_v1")
    conn.execute("DROP TABLE results_v1")
    conn.execute("PRAGMA user_version=2")


def _validate_result(row, *, allow_unclassified=False):
    """Reject malformed observations, even if an external writer bypassed CHECKs."""
    try:
        timestamp = datetime.fromisoformat(row["completed_at"])
        valid = (timestamp.utcoffset() == timedelta(0)
                 and row["outcome"] in ("PASS", "FAIL")
                 and type(row["exit_code"]) is int
                 and (row["outcome"] == "PASS") == (row["exit_code"] == 0)
                 and type(row["duration_ms"]) is int and row["duration_ms"] >= 0
                 and type(row["timeout_seconds"]) is int and 1 <= row["timeout_seconds"] <= 60
                 and (row["kind"] in ("wireguard", "amneziawg", "proxy", "composite")
                      or (allow_unclassified and row["kind"] is None
                          and row["outcome"] == "FAIL" and row["digest"] is None))
                 and (row["digest"] is None or re.fullmatch(r"[0-9a-f]{64}", row["digest"]))
                 and row["reason"] in (None, "unknown", "runtime", "cleanup", "timeout")
                 and ((row["check_type"] == "vpn" and row["mode"] in ("shared", "isolated")
                       and type(row["custom_url"]) is int and row["custom_url"] in (0, 1))
                      or (row["check_type"] == "icmp" and row["mode"] is None and row["custom_url"] is None)))
    except (ValueError, TypeError, OverflowError):
        valid = False
    if not valid:
        raise CheckStateError("Invalid saved check result")


class CheckStore:
    """One current row per logical profile and check type; last reset wins.

    The directory descriptor pins our application-owned path components.
    SQLite itself opens a pathname; this is not protection against arbitrary
    same-UID replacement. No transaction is held across a network check.
    """

    def __init__(self, profile_dir):
        configured = os.environ.get("XDG_STATE_HOME", "")
        self.base = Path(configured) if Path(configured).is_absolute() else (
            Path.home() / ".local" / "state")
        if ".." in self.base.parts or self.base.is_relative_to("/nix/store"):
            raise CheckStateError("Invalid check state location")
        try:
            self.scope = hashlib.sha256(
                os.fsencode(Path(profile_dir).expanduser().resolve())).hexdigest()
        except (OSError, RuntimeError):
            raise CheckStateError("Invalid profile directory identity") from None

    @contextlib.contextmanager
    def _directory(self, create=False):
        fd = os.open("/", DIR_FLAGS)
        try:
            for name in self.base.parts[1:]:
                next_fd = _open_component(fd, name, create, False)
                os.close(fd)
                fd = next_fd
            info = os.fstat(fd)
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o022:
                raise CheckStateError("Unsafe XDG state directory")
            for name in ("vpn-route", "checks", self.scope):
                next_fd = _open_component(fd, name, create, True)
                os.close(fd)
                fd = next_fd
            yield fd
        finally:
            os.close(fd)

    def _initialize(self, directory):
        # Publish a completely initialized database without replacing an
        # existing one. Concurrent first writers can independently prepare it;
        # only one link succeeds. SQLite then serializes their reset commits.
        folder = Path("/proc/self/fd") / str(directory)
        with tempfile.TemporaryDirectory(prefix=".check-init-", dir=folder) as temp:
            path = Path(temp) / _FILENAME
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | FILE_FLAGS, 0o600)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
            with contextlib.closing(_connect(path, "rw")) as conn:
                with conn:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute(_SCHEMA)
                    conn.execute("PRAGMA user_version=2")
            try:
                os.link(path, folder / _FILENAME)
            except FileExistsError:
                pass
            else:
                os.fsync(directory)

    @contextlib.contextmanager
    def _connection(self, *, write=False, create=False):
        try:
            with self._directory(create=create) as directory:
                try:
                    _check_file(directory, _FILENAME)
                except FileNotFoundError:
                    if not create:
                        raise
                    self._initialize(directory)
                    _check_file(directory, _FILENAME)
                for suffix in ("-journal", "-wal", "-shm"):
                    try:
                        _check_file(directory, _FILENAME + suffix)
                    except FileNotFoundError:
                        pass
                path = Path("/proc/self/fd") / str(directory) / _FILENAME
                with contextlib.closing(_connect(path, "rw" if write else "ro")) as conn:
                    with conn:
                        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                        version = _validate(conn)
                        if write and version == 1:
                            _upgrade(conn)
                        yield conn
        except FileNotFoundError:
            raise
        except CheckStateError:
            raise
        except (ValueError, OSError, sqlite3.Error):
            raise CheckStateError("Check state unavailable; commit outcome may be unconfirmed") from None

    def reset(self, names, check_type):
        """Atomically clear just selected rows; return their new owner token."""
        if check_type not in ("vpn", "icmp") or not names:
            raise CheckStateError("Invalid check reset")
        run_id = uuid.uuid4().hex
        try:
            with self._connection(write=True, create=True) as conn:
                conn.executemany(
                    "INSERT INTO results (profile_name, check_type, run_id) VALUES (?, ?, ?)"
                    " ON CONFLICT(profile_name, check_type) DO UPDATE SET run_id=excluded.run_id, "
                    + ", ".join(field + "=NULL" for field in _FIELDS),
                    ((name, check_type, run_id) for name in names))
        except FileNotFoundError:
            raise CheckStateError("Check state unavailable") from None
        return run_id

    def save(self, name, check_type, run_id, *, kind, completed_at, duration_ms,
             exit_code, digest, timeout_seconds, mode=None, custom_url=None, reason=None):
        """Commit one finalized outcome. False means a newer reset superseded it."""
        values = (kind, "PASS" if exit_code == 0 else "FAIL", completed_at,
                  duration_ms, exit_code, reason, digest, timeout_seconds, mode, custom_url)
        try:
            with self._connection(write=True) as conn:
                cursor = conn.execute(
                    "UPDATE results SET " + ", ".join(field + "=?" for field in _FIELDS)
                    + " WHERE profile_name=? AND check_type=? AND run_id=?",
                    (*values, name, check_type, run_id))
                saved = cursor.rowcount == 1
        except FileNotFoundError:
            raise CheckStateError("Check state unavailable") from None
        return saved

    def read(self, check_type):
        """Single read-only snapshot. Missing state is empty, broken state raises."""
        if check_type not in ("vpn", "icmp"):
            raise CheckStateError("Invalid check type")
        try:
            with self._connection() as conn:
                rows = {}
                allow_unclassified = conn.execute("PRAGMA user_version").fetchone()[0] == 2
                for row in conn.execute("SELECT * FROM results WHERE check_type=?", (check_type,)):
                    if row["outcome"] is None:
                        if any(row[field] is not None for field in _FIELDS):
                            raise CheckStateError("Invalid incomplete check result")
                        continue
                    _validate_result(row, allow_unclassified=allow_unclassified)
                    rows[row["profile_name"]] = dict(row)
                return rows
        except FileNotFoundError:
            return {}
