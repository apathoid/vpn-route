import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import subscription_http as http

URL = "https://example.invalid/private/SECRET_SENTINEL"


class FetchTests(unittest.TestCase):
    def test_https_url_and_user_agent_validation(self):
        for url in ("http://example.invalid", "https://user:pass@example.invalid",
                    "https://example.invalid/#fragment", "https://example.invalid:0",
                    "https://example.invalid/\nsecret", "https://example.invalid/\\foo"):
            with self.assertRaises(http.FetchError):
                http.validate_url(url)
        self.assertEqual(http.validate_url(URL), ("example.invalid", 443))
        with self.assertRaises(http.FetchError):
            http.validate_user_agent("agent\r\nHeader: injected")

    def test_redirect_policy_and_shared_deadline(self):
        new = "https://example.invalid/next"
        with patch.object(http, "_request", side_effect=[(302, new, b""), (200, "", b"body")]) as request:
            self.assertEqual(http.fetch(URL, "custom"), b"body")
        self.assertEqual(request.call_args_list[0].args[2], request.call_args_list[1].args[2])
        self.assertEqual(request.call_args_list[1].args[:2], (new, "custom"))
        for redirect in ("http://example.invalid/next", "https://other.invalid/private",
                         "https://example.invalid:444/next"):
            with patch.object(http, "_request", return_value=(302, redirect, b"")) as request:
                with self.assertRaises(http.FetchError) as caught:
                    http.fetch(URL)
                self.assertNotIn("SECRET_SENTINEL", str(caught.exception))
                self.assertEqual(request.call_count, 1)
        with patch.object(http, "_request", return_value=(302, new, b"")) as request:
            with self.assertRaises(http.FetchError):
                http.fetch(URL)
            self.assertEqual(request.call_count, http.MAX_REDIRECTS + 1)

    def test_http_status_and_empty(self):
        for status in (304, 401, 403, 404, 429, 500):
            with patch.object(http, "_request", return_value=(status, "", b"SECRET_SENTINEL")):
                with self.assertRaisesRegex(http.FetchError, str(status)) as caught:
                    http.fetch(URL)
                self.assertNotIn("SECRET_SENTINEL", str(caught.exception))
        with patch.object(http, "_request", return_value=(200, "", b"")):
            with self.assertRaises(http.FetchError):
                http.fetch(URL)

    def fake_curl(self, source):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        executable = Path(temp.name) / "curl"
        executable.write_text("#!" + sys.executable + "\n" + source, encoding="utf-8")
        executable.chmod(0o700)
        return patch.dict(os.environ, {"PATH": temp.name + ":" + os.environ.get("PATH", "")})

    def test_actual_child_secret_stdin_and_curl_options(self):
        source = """
import os, sys
assert 'SECRET_SENTINEL' not in repr(sys.argv)
assert 'CUSTOM_SECRET' not in repr(sys.argv)
assert sys.argv[1:4] == ['-q', '--config', '-']
assert '--location' not in sys.argv and '--insecure' not in sys.argv
assert '--proto' in sys.argv and '=https' in sys.argv
assert '--noproxy' in sys.argv
config = sys.stdin.read()
assert 'url = "https://example.invalid/private/SECRET_SENTINEL"' in config
assert 'user-agent = "CUSTOM_SECRET"' in config
sys.stdout.buffer.write(b'body')
sys.stderr.write('200\\n')
"""
        with self.fake_curl(source):
            self.assertEqual(http.fetch(URL, "CUSTOM_SECRET"), b"body")

    def test_child_body_metadata_bounds_and_timeout(self):
        with patch.object(http, "MAX_BODY", 32):
            with self.fake_curl("import sys\nsys.stdout.buffer.write(b'x'*10000)\n"):
                with self.assertRaisesRegex(http.FetchError, "too large"):
                    http.fetch(URL)
        with patch.object(http, "MAX_META", 32):
            with self.fake_curl("import sys\nsys.stderr.write('x'*10000)\n"):
                with self.assertRaisesRegex(http.FetchError, "too large"):
                    http.fetch(URL)
        with patch.object(http, "TIMEOUT", 0.3):
            with self.fake_curl("import time,sys\nwhile True:\n sys.stdout.write('x'); sys.stdout.flush(); time.sleep(.02)\n"):
                start = time.monotonic()
                with self.assertRaisesRegex(http.FetchError, "timed out"):
                    http.fetch(URL)
                self.assertLess(time.monotonic() - start, 3)

    def test_child_failure_does_not_expose_diagnostics(self):
        with self.fake_curl("import sys\nsys.stderr.write('SECRET_SENTINEL'); sys.exit(60)\n"):
            with self.assertRaises(http.FetchError) as caught:
                http.fetch(URL)
            self.assertNotIn("SECRET_SENTINEL", str(caught.exception))
