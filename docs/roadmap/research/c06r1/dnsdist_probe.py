"""Research-only dnsdist 2.0.10 ACK probe on loopback high ports. No root."""
import concurrent.futures
import os
import pathlib
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import dns.exception
import dns.message
import dns.query
import dns.rcode
import dns.rrset


def answer(wire):
    q = dns.message.from_wire(wire)
    r = dns.message.make_response(q)
    if q.question[0].rdtype == dns.rdatatype.A:
        r.answer.append(dns.rrset.from_text(q.question[0].name, 60, 'IN', 'A', '192.0.2.9'))
    return r.to_wire()


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        sock.sendto(answer(wire), self.client_address)


class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        while True:
            prefix = self.rfile.read(2)
            if len(prefix) != 2:
                return
            wire = self.rfile.read(int.from_bytes(prefix, 'big'))
            r = answer(wire)
            self.wfile.write(len(r).to_bytes(2, 'big') + r)


class TCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


def run():
    if os.geteuid() == 0:
        raise SystemExit('Refusing root; run as an ordinary user')
    executable = shutil.which('dnsdist')
    if not executable:
        raise SystemExit('BLOCKED: dnsdist binary unavailable')
    version = subprocess.run([executable, '--version'], capture_output=True, text=True, check=True)
    if 'dnsdist 2.0.10' not in version.stdout + version.stderr:
        raise SystemExit('BLOCKED: exact dnsdist 2.0.10 required')
    print(version.stdout + version.stderr)
    with tempfile.TemporaryDirectory(prefix='c06-') as td, \
            socketserver.UDPServer(('127.0.0.1', 0), UDP) as udp, \
            TCPServer(udp.server_address, TCP) as tcp, \
            socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as reg:
        directory = pathlib.Path(td)
        reg.bind(str(directory / 'reg'))
        reg.settimeout(0.1)
        reply = str(directory / 'reply')
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            port = reserve.getsockname()[1]
        if port < 1024:
            raise RuntimeError('unexpected privileged port')
        stop = threading.Event()
        seen = []
        timers = []
        def send(payload):
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
                try:
                    sock.sendto(payload, reply)
                except OSError:
                    pass  # synthetic frontend already stopped
        def registrar():
            while not stop.is_set():
                try:
                    msg = reg.recv(65547)
                except socket.timeout:
                    continue
                token, wire = msg.split(b':', 1)
                q = dns.message.from_wire(wire)
                mode = str(q.question[0].name).split('.')[0]
                seen.append(mode)
                if mode == 'timeout':
                    continue
                verdict = b'NACK' if mode == 'nack' else b'ACK'
                payload = token + b':' + verdict
                if mode == 'malformed':
                    payload += b'!'
                delay = {'delay': 0.2, 'late': 0.9}.get(mode, 0)
                if delay:
                    timer = threading.Timer(delay, send, (payload,))
                    timers.append(timer)
                    timer.start()
                else:
                    send(payload)
                    if mode == 'duplicate':
                        send(payload)
        for server in (udp, tcp):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        worker = threading.Thread(target=registrar, daemon=True)
        worker.start()
        env = dict(os.environ, C06_FRONTEND=str(port), C06_UPSTREAM=str(udp.server_address[1]),
                   C06_REGISTRAR=str(directory / 'reg'), C06_REPLY=reply)
        config = pathlib.Path(__file__).with_suffix('.lua').resolve()
        with (directory / 'dnsdist.log').open('w+') as log:
            proc = subprocess.Popen([executable, '--supervised', '-C', str(config)],
                                    env=env, cwd=td, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT)
            def query(name, transport='udp', success=True, minimum=0):
                q = dns.message.make_query(name, 'A', use_edns=0)
                start = time.monotonic()
                try:
                    r = getattr(dns.query, transport)(q, '127.0.0.1', port=port, timeout=1.6)
                except (dns.exception.Timeout, EOFError, OSError):
                    if success:
                        raise
                    return
                assert q.is_response(r), name
                if success:
                    assert r.rcode() == dns.rcode.NOERROR and len(r.answer) == 1, (name, r)
                    assert r.answer[0][0].address == '192.0.2.9', (name, r)
                    assert time.monotonic() - start >= minimum, name
                else:
                    assert r.rcode() != dns.rcode.NOERROR and not r.answer, (name, r)
            try:
                for attempt in range(20):
                    if proc.poll() is not None:
                        raise RuntimeError('dnsdist exited during startup')
                    try:
                        query('ready.other.test.')
                        break
                    except (dns.exception.Timeout, OSError):
                        time.sleep(0.05)
                else:
                    raise RuntimeError('dnsdist not ready')
                for transport in ('udp', 'tcp'):
                    for mode in ('ack', 'delay', 'duplicate', 'ack'):
                        query(mode + '.match.test.', transport, minimum=0.15 if mode == 'delay' else 0)
                    for mode in ('nack', 'timeout', 'malformed', 'callback-before', 'callback-after', 'late'):
                        query(mode + '.match.test.', transport, success=False)
                    query('ack.match.test.', transport)
                    before = len(seen)
                    query('unmatched.other.test.', transport)
                    assert len(seen) == before
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    futures = [pool.submit(query, name, transport, success, minimum)
                               for name, transport, success, minimum in (
                                   ('delay.match.test.', 'udp', True, 0.15),
                                   ('ack.match.test.', 'tcp', True, 0),
                                   ('timeout.match.test.', 'udp', False, 0),
                                   ('unmatched.other.test.', 'tcp', True, 0))]
                    for future in futures:
                        future.result()
                time.sleep(1)
                stop.set()
                worker.join(1)
                assert not worker.is_alive()
                reg.close()  # datagram peer disappearance, not stream EOF
                query('ack.match.test.', success=False)
                query('ack.match.test.', 'tcp', success=False)
                print('PASS: synthetic dnsdist publication probe (not native routing)')
            except BaseException:
                log.seek(0)
                print(log.read())
                raise
            finally:
                stop.set()
                worker.join(1)
                for timer in timers:
                    timer.cancel()
                    timer.join()
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                for server in (udp, tcp):
                    server.shutdown()


if __name__ == '__main__':
    run()
