"""Private, per-profile-directory subscription state (no network or VPN effects).

One atomic JSON document is the publication boundary. Readers capture a whole
document without taking a writer lock. All mutation goes through writer().
This module does not validate sing-box semantics or authorize privileged input.
"""
import contextlib
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import unicodedata
from urllib.parse import urlsplit, unquote, parse_qsl

from proxy_composite_contract import prepare_outbound, canonical_json
from subscription_http import validate_url, validate_user_agent
from subscription_converter import node_identity

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
MAX_STATE = 16 * 1024 * 1024
STATE_VERSION = 2
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks"}


class StateError(ValueError):
    """Invalid or unsafe local subscription state."""


class DurabilityError(StateError):
    """Publication/removal happened, but directory durability is unconfirmed."""


def component(name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise StateError("Invalid subscription name")
    return name


def slugify(value):
    ascii_value = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9_-]+", "-", ascii_value).strip("-_")


def secret_patterns(outbounds, url=None):
    """Known auth values, not a classifier of arbitrary URL components.

    Short auth values are matched only against the whole name. For URL values
    consider explicit auth query keys and an opaque-looking terminal path
    component; ordinary routing/format components are not credentials.
    """
    values = {outbound[k] for outbound in outbounds for k in ("uuid", "password")
              if isinstance(outbound.get(k), str) and outbound[k]}
    if url:
        parts = urlsplit(url)
        values.update(value for key, value in parse_qsl(parts.query, keep_blank_values=False)
                      if key.casefold() in {"token", "access_token", "auth", "key", "api_key", "password"})
        tail = unquote(parts.path.rstrip("/").rsplit("/", 1)[-1])
        if len(tail) >= 12 and re.search(r"[^a-zA-Z]", tail):
            values.add(tail)
        values.add(url)
    def rules(items):
        return ({x for x in items if x}, sorted({x for x in items if len(x) >= 8}, key=len))
    return rules({value.casefold() for value in values}), rules({slugify(value) for value in values})


def assert_public(value, patterns):
    def contains(text, rules):
        exact, candidates = rules
        if text in exact:
            return True
        for candidate in candidates:
            if len(candidate) > len(text):
                return False
            if candidate in text:
                return True
        return False

    raw, normalized = patterns
    if contains(value.casefold(), raw) or contains(slugify(value), normalized):
        raise StateError("Node name contains known authentication or URL material")


def identity_label(identity):
    """Extract the label from a validated legacy or current identity."""
    return identity[0] if len(identity) in (2, 4) else ""


def effective_identity(entry):
    """Use only after structural validation of the stored document."""
    return node_identity(identity_label(entry["identity"]), entry["outbound"])


def validate_public_names(document):
    """Public catalog policy is separate from structural state validation."""
    patterns = secret_patterns((entry["outbound"] for entry in document["profiles"].values()), document["url"])
    for name, entry in document["profiles"].items():
        identity = entry["identity"]
        assert_public(identity_label(identity) or entry["outbound"]["server"], patterns)
        assert_public(name, patterns)


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise StateError("Duplicate JSON key")
        result[key] = value
    return result


def _constant(_value):
    raise StateError("Invalid JSON number")


def _depth(value, depth=0):
    if isinstance(value, float) and not math.isfinite(value):
        raise StateError("Invalid JSON number")
    if depth > 16:
        raise StateError("Subscription state too deeply nested")
    if isinstance(value, dict):
        for item in value.values():
            _depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _depth(item, depth + 1)


def _validate(document):
    _depth(document)
    if (not isinstance(document, dict)
            or set(document) != {"version", "url", "user_agent", "last_attempt_at",
                                 "last_success_at", "last_result", "profiles"}
            or type(document["version"]) is not int or document["version"] not in (1, STATE_VERSION)
            or not isinstance(document["url"], str) or not document["url"]
            or not isinstance(document["last_result"], str)
            or not isinstance(document["profiles"], dict)
            or not 1 <= len(document["profiles"]) <= 4096):
        raise StateError("Invalid subscription state")
    for key in ("user_agent", "last_attempt_at", "last_success_at"):
        if document[key] is not None and not isinstance(document[key], str):
            raise StateError("Invalid subscription metadata")
    try:
        validate_url(document['url'])
        validate_user_agent(document['user_agent'])
    except ValueError:
        raise StateError('Invalid subscription metadata') from None
    identities = set()
    for name, entry in document["profiles"].items():
        component(name)
        if (not isinstance(entry, dict) or set(entry) != {"identity", "outbound"}
                or not isinstance(entry["outbound"], dict)
                or not isinstance(entry["outbound"].get("type"), str)
                or entry["outbound"]["type"] not in PROTOCOLS):
            raise StateError("Invalid stored proxy entry")
        try:
            # Reuse the runtime structural contract with a synthetic pin; no DNS/native process.
            outbound = entry["outbound"]
            if set(outbound) & {"tag", "_vpn_route"}:
                raise ValueError("runtime-owned field in managed source")
            prepared, _, _, _ = prepare_outbound(outbound, lambda _: "192.0.2.1")
            if len(canonical_json(prepared)) > 65536:
                raise ValueError("oversized outbound")
            canonical_json(outbound)
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            raise StateError("Invalid stored proxy entry") from None
        raw = entry["identity"]
        labeled_length = 2 if document["version"] == 1 else 4
        if (not isinstance(raw, list) or len(raw) not in (3, labeled_length)
                or any(not isinstance(x, str) or not x for x in raw)):
            raise StateError("Invalid stored proxy identity")
        identity = tuple(raw)
        expected = node_identity(identity_label(identity), outbound)
        if document["version"] == 1 and len(identity) == 2:
            expected = expected[:2]
        if identity != expected:
            raise StateError("Invalid stored proxy identity")
        if identity in identities:
            raise StateError("Duplicate stored proxy identity")
        identities.add(identity)


def _decode(raw):
    try:
        if len(raw) > MAX_STATE:
            raise StateError("Subscription state too large")
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                              parse_constant=_constant)
        _validate(document)
        return document
    except (UnicodeError, RecursionError, ValueError, TypeError, KeyError) as exc:
        if isinstance(exc, StateError):
            raise
        raise StateError("Invalid subscription state") from None


def _encode(document):
    try:
        _validate(document)
        data = (json.dumps(document, sort_keys=True, ensure_ascii=True,
                           separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")
        if len(data) > MAX_STATE:
            raise StateError("Subscription state too large")
        return data
    except (ValueError, TypeError, RecursionError) as exc:
        if isinstance(exc, StateError):
            raise
        raise StateError("Invalid subscription state") from None


def _check_file(fd, *, reader=False):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink not in ((0, 1) if reader else (1,))):
        raise StateError("Unsafe subscription state file")
    return info


def _read(directory, filename):
    fd = os.open(filename, os.O_RDONLY | FILE_FLAGS, dir_fd=directory)
    try:
        if _check_file(fd, reader=True).st_size > MAX_STATE:
            raise StateError("Subscription state too large")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return _decode(stream.read(MAX_STATE + 1))
    finally:
        os.close(fd)


def _sync_directory(fd):
    try:
        os.fsync(fd)
    except OSError:
        raise DurabilityError("State changed; directory durability unconfirmed") from None


def _publish(directory, filename, document):
    data = _encode(document)
    temporary = ".stage-" + filename + "-" + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | FILE_FLAGS,
                 0o600, dir_fd=directory)
    try:
        try:
            os.fchmod(fd, 0o600)
            _check_file(fd)
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(fd)
        # Replacing a symlink would not follow it, but an unsafe existing
        # target is an error, not a way to silently overwrite corrupt state.
        try:
            _read(directory, filename)
        except FileNotFoundError:
            pass
        os.replace(temporary, filename, src_dir_fd=directory, dst_dir_fd=directory)
        _sync_directory(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def _open_component(parent, name, create, private):
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
        else:
            os.fsync(parent)
    fd = os.open(name, DIR_FLAGS, dir_fd=parent)
    try:
        info = os.fstat(fd)
        mode = stat.S_IMODE(info.st_mode)
        if private:
            safe = info.st_uid == os.getuid() and mode == 0o700
        else:
            # Ancestors can be root-owned (including a sticky /tmp), or
            # caller-owned, but never writable by arbitrary other users.
            safe = (info.st_uid in (0, os.getuid()) and
                    (not mode & 0o022 or
                     (info.st_uid == 0 and bool(mode & stat.S_ISVTX))))
        if not safe:
            raise StateError("Unsafe subscription state directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _clean_staging(directory, filename):
    # The lock for this subscription is already held; never touch another
    # subscription's staging files or follow links.
    pattern = re.compile(re.escape(".stage-" + filename + "-") + r"[0-9a-f]{32}")
    for entry in os.listdir(directory):
        if not pattern.fullmatch(entry):
            continue
        try:
            fd = os.open(entry, os.O_RDONLY | FILE_FLAGS, dir_fd=directory)
        except FileNotFoundError:
            continue
        try:
            _check_file(fd)
            os.unlink(entry, dir_fd=directory)
        finally:
            os.close(fd)


class SubscriptionStore:
    """Scoped local state; open directory descriptors pin managed components."""

    def __init__(self, profile_dir):
        configured = os.environ.get("XDG_STATE_HOME", "")
        base = Path(configured) if configured and Path(configured).is_absolute() else (
            Path.home() / ".local" / "state")
        # Reject traversal rather than following an alias to an untrusted
        # destination. The *profileDir* identity, in contrast, is canonical.
        if ".." in base.parts or base.is_relative_to("/nix/store"):
            raise StateError("Invalid subscription state location")
        self.base = base
        self.scope = hashlib.sha256(os.fsencode(Path(profile_dir).expanduser().resolve())).hexdigest()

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
                raise StateError("Unsafe XDG state directory")
            for name in ("vpn-route", "subscriptions", self.scope):
                next_fd = _open_component(fd, name, create, True)
                os.close(fd)
                fd = next_fd
            yield fd
        finally:
            os.close(fd)

    def names(self):
        try:
            with self._directory() as directory:
                return sorted(name[:-5] for name in os.listdir(directory)
                              if name.endswith(".json") and NAME.fullmatch(name[:-5]))
        except FileNotFoundError:
            return []

    def load(self, name):
        with self._directory() as directory:
            return _read(directory, component(name) + ".json")

    @contextlib.contextmanager
    def writer(self, name):
        """Hold stable per-name lock across the entire caller's transaction."""
        name = component(name)
        with self._directory(create=True) as directory:
            locks = _open_component(directory, "locks", True, True)
            try:
                lock = os.open(name + ".lock", os.O_RDWR | os.O_CREAT | FILE_FLAGS,
                               0o600, dir_fd=locks)
                try:
                    _check_file(lock)
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    _clean_staging(directory, name + ".json")
                    transaction = _Writer(directory, name + ".json")
                    try:
                        yield transaction
                    finally:
                        transaction.directory = None
                finally:
                    os.close(lock)
            finally:
                os.close(locks)


class _Writer:
    def __init__(self, directory, filename):
        self.directory = directory
        self.filename = filename

    def _fd(self):
        if self.directory is None:
            raise StateError("Subscription transaction closed")
        return self.directory

    def load(self):
        return _read(self._fd(), self.filename)

    def publish(self, document):
        _publish(self._fd(), self.filename, document)

    def remove(self):
        directory = self._fd()
        # A corrupt regular document may be removed without interpreting it.
        fd = os.open(self.filename, os.O_RDONLY | FILE_FLAGS, dir_fd=directory)
        try:
            _check_file(fd)
            os.unlink(self.filename, dir_fd=directory)
            _sync_directory(directory)
        finally:
            os.close(fd)
