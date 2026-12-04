"""Unprivileged bounded HTTPS transport using the existing curl dependency.

The secret URL and optional User-Agent enter curl via a private anonymous
stdin file, never through argv. Redirects are handled explicitly and no proxy
environment is used. This module does not perform VPN or endpoint DNS probes.
"""
import os
import re
import selectors
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

MAX_BODY = 8 * 1024 * 1024
MAX_META = 128 * 1024
MAX_URL = 4096
MAX_REDIRECTS = 5
TIMEOUT = 30
DEFAULT_UA = "vpn-route"


class FetchError(ValueError):
    pass


def validate_url(url):
    if (not isinstance(url, str) or not 1 <= len(url) <= MAX_URL
            or any(ord(c) < 33 or ord(c) > 126 for c in url)
            or "\\" in url or "#" in url or re.search(r"%(?![0-9A-Fa-f]{2})", url)):
        raise FetchError("Invalid HTTPS subscription URL")
    try:
        parts = urlsplit(url)
        port = parts.port
        if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.password is not None or not parts.netloc
                or not re.fullmatch(r"[A-Za-z0-9._-]+", parts.hostname)
                or port is not None and not 1 <= port <= 65535):
            raise ValueError()
        return (parts.hostname.lower(), port or 443)
    except ValueError:
        raise FetchError("Invalid HTTPS subscription URL") from None


def validate_user_agent(user_agent):
    if user_agent is not None and (
            not isinstance(user_agent, str) or not 1 <= len(user_agent) <= 512
            or any(ord(c) < 32 or ord(c) > 126 for c in user_agent)):
        raise FetchError("Invalid subscription User-Agent")


def _quoted(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _request(url, user_agent, deadline, ca_file=None):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise FetchError("Subscription fetch timed out")
    args = ["curl", "-q", "--config", "-", "--silent", "--globoff",
            "--proto", "=https", "--noproxy", "*", "--max-time", str(remaining),
            "--max-filesize", str(MAX_BODY), "--header", "Accept-Encoding: identity",
            "--write-out", "%{stderr}%{http_code}\n%{redirect_url}"]
    if ca_file:
        args += ["--cacert", ca_file]
    # Anonymous temporary file: subprocess never receives the URL in argv or
    # environment. No output file path is accepted from remote input.
    with tempfile.TemporaryFile(mode="w+b") as stdin:
        stdin.write(("url = " + _quoted(url) + "\nuser-agent = " +
                     _quoted(user_agent or DEFAULT_UA) + "\n").encode("ascii"))
        stdin.seek(0)
        try:
            proc = subprocess.Popen(args, stdin=stdin, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, close_fds=True)
        except OSError:
            raise FetchError("Subscription HTTP client unavailable") from None
        try:
            output, metadata = bytearray(), bytearray()
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ, (output, MAX_BODY))
                selector.register(proc.stderr, selectors.EVENT_READ, (metadata, MAX_META))
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise FetchError("Subscription fetch timed out")
                    events = selector.select(remaining)
                    if not events:
                        raise FetchError("Subscription fetch timed out")
                    for key, _ in events:
                        buf, limit = key.data
                        chunk = os.read(key.fd, min(65536, limit + 1 - len(buf)))
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        buf.extend(chunk)
                        if len(buf) > limit:
                            raise FetchError("Subscription HTTP response too large")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FetchError("Subscription fetch timed out")
            try:
                code = proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                raise FetchError("Subscription fetch timed out") from None
            if code == 28:
                raise FetchError("Subscription fetch timed out")
            if code == 63:
                raise FetchError("Subscription HTTP response too large")
            if code != 0:
                raise FetchError("Subscription HTTPS request failed")
            try:
                status, redirect = metadata.decode("utf-8").split("\n", 1)
                if not re.fullmatch(r"[0-9]{3}", status):
                    raise ValueError()
            except (UnicodeError, ValueError):
                raise FetchError("Invalid subscription HTTP response") from None
            return int(status), redirect, bytes(output)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdout.close()
            proc.stderr.close()


def fetch(url, user_agent=None, *, ca_file=None):
    """Fetch one subscription, same-origin HTTPS redirects only."""
    origin = validate_url(url)
    validate_user_agent(user_agent)
    deadline = time.monotonic() + TIMEOUT
    for attempt in range(MAX_REDIRECTS + 1):
        try:
            status, redirect, body = _request(url, user_agent, deadline, ca_file)
        except OSError:
            raise FetchError("Subscription HTTPS request failed") from None
        if status == 200:
            if not body:
                raise FetchError("Empty subscription HTTP response")
            return body
        if status in (301, 302, 303, 307, 308):
            if attempt == MAX_REDIRECTS:
                raise FetchError("Subscription redirect limit exceeded")
            if validate_url(redirect) != origin:
                raise FetchError("Cross-origin subscription redirect rejected")
            url = redirect
            continue
        raise FetchError("Subscription HTTP status " + str(status))
    raise FetchError("Subscription redirect limit exceeded")
