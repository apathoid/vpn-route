"""Real loopback HTTPS/curl fixture; no external network, VPN or sudo."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import subscription_http as http

BODY = b"vless://11111111-1111-4111-8111-111111111111@example.invalid:443#synthetic"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/feed")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/downgrade":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1/secret")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/status":
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/empty":
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            body = BODY if self.headers.get("User-Agent") == "fixture-agent" else b"wrong UA"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass


@unittest.skipUnless(shutil.which("curl") and shutil.which("openssl"), "curl/openssl required")
class RealHTTPSFixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        key, cert = root / "key.pem", root / "cert.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", str(key), "-out", str(cert)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.cert = str(cert)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(self.server.server_close)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_port
        self.url = f"https://localhost:{self.port}"

    def test_real_https_redirect_ua_and_certificate(self):
        self.assertEqual(http.fetch(self.url+"/redirect", "fixture-agent", ca_file=self.cert), BODY)
        # Production verification stays enabled. The untrusted cert and the
        # IP hostname not in the cert SAN must both fail.
        for url, ca in ((self.url+"/feed", None),
                        (f"https://127.0.0.1:{self.port}/feed", self.cert)):
            with self.assertRaises(http.FetchError):
                http.fetch(url, "fixture-agent", ca_file=ca)

    def test_real_https_errors_and_body_limit(self):
        for path in ("/downgrade", "/status", "/empty"):
            with self.assertRaises(http.FetchError):
                http.fetch(self.url+path, "fixture-agent", ca_file=self.cert)
        with mock.patch.object(http, "MAX_BODY", 32):
            with self.assertRaises(http.FetchError):
                http.fetch(self.url+"/feed", "fixture-agent", ca_file=self.cert)
