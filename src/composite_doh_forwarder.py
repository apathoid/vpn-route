#!/usr/bin/env python3
"""Unprivileged, namespace-local DNS wireformat -> RFC 8484 DoH relay.

Does not consult system DNS, change routes, create firewall rules, or execute
user-supplied programs. Every HTTPS connection is made to the literal pinned
IPv4 address, with SNI and certificate validation against the URL hostname.
Queries are bound to loopback on a dynamically allocated UDP/TCP port.
"""
import concurrent.futures
import http.client
import json
import os
import threading
import selectors
import signal
import socket
import ssl
import struct
import sys
from urllib.parse import urlsplit

MAX_QUERY = 4096
MAX_RESPONSE = 65535
MAX_PENDING = 48
TIMEOUT = 4.0


def servfail(query):
    if len(query) < 12:
        return b''
    # RCODE=2 SERVFAIL. Echo the original question when well formed so that
    # dnsmasq can correlate the failure with its outstanding request.
    if query[4:6] != b'\x00\x01':
        return query[:2] + b'\x81\x82' + b'\x00' * 8
    offset = 12
    try:
        while offset < len(query):
            label_length = query[offset]
            offset += 1
            if label_length == 0:
                break
            if label_length > 63 or offset + label_length > len(query):
                raise ValueError('bad question')
            offset += label_length
        if offset + 4 > len(query):
            raise ValueError('short question')
        question = query[12:offset + 4]
        return query[:2] + b'\x81\x82' + b'\x00\x01' + b'\x00' * 6 + question
    except ValueError:
        return query[:2] + b'\x81\x82' + b'\x00' * 8


def exchange(query, upstream, *, ca_file=None):
    """Return a validated DNS wire response. Never use a hostname resolver."""
    if not 12 <= len(query) <= MAX_QUERY:
        raise ValueError('invalid DNS request length')
    parsed = urlsplit(upstream['url'])
    hostname = parsed.hostname
    address = upstream['bootstrap_ip']
    context = ssl.create_default_context(cafile=ca_file)
    # URL path is already sanitized by the root-side DNS contract.
    # Use an AF_INET socket directly: not even getaddrinfo() is needed for
    # bootstrap, avoiding all NSS/resolved interaction inside the namespace.
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        raw.settimeout(TIMEOUT)
        raw.connect((address, 443))
        sock = context.wrap_socket(raw, server_hostname=hostname)
        try:
            sock.settimeout(TIMEOUT)
            hostname_header = hostname + (':443' if parsed.port else '')
            # RFC 8484 recommends a zero DNS transaction ID for DoH.
            # Restore the original client's ID on the loopback response.
            wire_query = b'\x00\x00' + query[2:]
            request = (f'POST {parsed.path} HTTP/1.1\r\n'
                       f'Host: {hostname_header}\r\n'
                       'Content-Type: application/dns-message\r\n'
                       'Accept: application/dns-message\r\n'
                       f'Content-Length: {len(wire_query)}\r\n'
                       'Connection: close\r\n\r\n').encode('ascii') + wire_query
            sock.sendall(request)
            response = http.client.HTTPResponse(sock, method='POST')
            response.begin()
            if response.status != 200:
                raise ValueError('DoH HTTP status not 200')
            if response.getheader('content-type', '').split(';', 1)[0].strip().lower() != 'application/dns-message':
                raise ValueError('unexpected DoH content type')
            body = response.read(MAX_RESPONSE + 1)
            if (not 12 <= len(body) <= MAX_RESPONSE or body[:2] != b'\x00\x00'
                    or not (body[2] & 0x80)):
                raise ValueError('invalid DoH DNS wire response')
            return query[:2] + body[2:]
        finally:
            sock.close()
    finally:
        raw.close()


def receive_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)


def serve(upstream, *, ca_file=None, ready=None, stop=None):
    """Serve simultaneous local UDP/TCP queries with bounded concurrent work."""
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    selector = selectors.DefaultSelector()
    gate = threading.BoundedSemaphore(MAX_PENDING)
    stopping = stop or (lambda: False)
    try:
        for _ in range(30):
            udp.bind(('127.0.0.1', 0))
            port = udp.getsockname()[1]
            try:
                tcp.bind(('127.0.0.1', port))
                break
            except OSError:
                udp.close()
                udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        else:
            raise RuntimeError('cannot bind both UDP and TCP on loopback')
        tcp.listen(32)
        selector.register(udp, selectors.EVENT_READ, 'udp')
        selector.register(tcp, selectors.EVENT_READ, 'tcp')
        if ready:
            ready(port)

        def process(query):
            try:
                return exchange(query, upstream, ca_file=ca_file)
            except (OSError, ssl.SSLError, ValueError, http.client.HTTPException):
                return servfail(query)

        def udp_reply(query, peer):
            try:
                reply = process(query)
                if reply:
                    udp.sendto(reply, peer)
            except OSError:
                pass
            finally:
                gate.release()

        def tcp_reply(conn):
            try:
                conn.settimeout(TIMEOUT)
                header = receive_exact(conn, 2)
                if not header:
                    return
                length = struct.unpack('!H', header)[0]
                if length < 12 or length > MAX_QUERY:
                    return
                query = receive_exact(conn, length)
                if not query:
                    return
                reply = process(query)
                if reply:
                    conn.sendall(struct.pack('!H', len(reply)) + reply)
            except (OSError, ValueError):
                pass
            finally:
                conn.close()
                gate.release()

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            while not stopping():
                for key, _ in selector.select(timeout=0.5):
                    if key.data == 'udp':
                        packet, sender = udp.recvfrom(MAX_QUERY + 1)
                        if 12 <= len(packet) <= MAX_QUERY and gate.acquire(blocking=False):
                            pool.submit(udp_reply, packet, sender)
                    else:
                        conn, _ = tcp.accept()
                        if gate.acquire(blocking=False):
                            pool.submit(tcp_reply, conn)
                        else:
                            conn.close()
    finally:
        selector.close()
        udp.close()
        tcp.close()


def main():
    if len(sys.argv) != 2:
        raise SystemExit('usage: composite_doh_forwarder.py JSON_UPSTREAM')
    upstream = json.loads(sys.argv[1]); stopped = False
    # The root supervisor has already strictly validated the canonical plan.
    # This process runs as uid/gid 65534 in the namespace.
    def terminate(_signum, _frame):
        nonlocal stopped
        stopped = True
    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    serve(upstream, ca_file=os.environ.get('VPN_ROUTE_DOH_CA_FILE'),
          ready=lambda port: print('READY', port, flush=True),
          stop=lambda: stopped)


if __name__ == '__main__':
    main()
