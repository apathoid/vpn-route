"""Research-only dnsdist 2.0.10 publication probe. Linux, ordinary user."""
import concurrent.futures
import contextlib
import os
import pathlib
import queue
import re
import select
import secrets
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rrset

BATCH = {'delay': (10,), 'nack': (20,), 'multi': (30, 31), 'timeout': (40,),
         'duplicate': (50,), 'late': (60,), 'replacement': (70,), 'gc': (80,)}


def expected(q, tcp=False):
    r = dns.message.make_response(q)
    r.flags |= dns.flags.RA
    mode = str(q.question[0].name).split('.')[0]
    if mode == 'tc' and not tcp:
        r.flags |= dns.flags.TC
        return r
    owner = q.question[0].name
    if mode == 'cname':
        r.answer.append(dns.rrset.from_text(owner, 47, 'IN', 'CNAME', 'cdn.match.test.'))
        owner = 'cdn.match.test.'
    r.answer.append(dns.rrset.from_text(owner, 37, 'IN', 'A',
                    *['192.0.2.' + str(n) for n in BATCH.get(mode, (9,))]))
    if mode in ('cname', 'large', 'wide'):
        r.authority.append(dns.rrset.from_text('match.test.', 41, 'IN', 'NS', 'ns.match.test.'))
        r.additional.append(dns.rrset.from_text('ns.match.test.', 29, 'IN', 'A', '192.0.2.99'))
    if mode in ('large', 'wide'):
        for n in range(12 if mode == 'large' else 3):
            r.additional.append(dns.rrset.from_text(f't{n}.match.test.', 31, 'IN', 'TXT', '"' + 'x'*190 + '"'))
    if mode == 'edns':
        r.use_edns(edns=0, ednsflags=dns.flags.DO, payload=1232,
                   options=[dns.edns.GenericOption(65001, b'c06')])
    return r


def check_response(q, actual, tcp):
    want = expected(q, tcp)
    assert q.is_response(actual) and actual.id == q.id, (q, actual)
    assert actual.flags == want.flags and actual.rcode() == want.rcode(), (want, actual)
    assert actual.question == want.question
    for a, b in zip((actual.answer, actual.authority, actual.additional),
                    (want.answer, want.authority, want.additional)):
        assert len(a) == len(b), (a, b)
        assert all(any(x == y and x.ttl == y.ttl for y in b) for x in a), (a, b)
    assert (actual.edns, actual.ednsflags, actual.options) == (want.edns, want.ednsflags, want.options)
    # The native frontend may adjust advertised EDNS UDP payload size.


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        sock.sendto(expected(dns.message.from_wire(wire)).to_wire(), self.client_address)


class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        while True:
            try:
                prefix = self.rfile.read(2)
            except TimeoutError:
                return  # idle pooled connection
            if not prefix:
                return
            assert len(prefix) == 2
            size = int.from_bytes(prefix, 'big')
            wire = self.rfile.read(size)
            assert len(wire) == size
            r = expected(dns.message.from_wire(wire), True).to_wire()
            self.wfile.write(len(r).to_bytes(2, 'big') + r)


class Errors:
    def handle_error(self, request, client_address):
        self.errors.put(sys.exc_info()[1])


class UDPServer(Errors, socketserver.UDPServer):
    pass


class TCPServer(Errors, socketserver.ThreadingTCPServer):
    daemon_threads = True


def make_query(name, ident=None):
    q = dns.message.make_query(name, 'A', use_edns=0, payload=1232)
    if ident is not None:
        q.id = ident
    return q


def lookup(q, port, transport, timeout=3):
    return getattr(dns.query, transport)(q, '127.0.0.1', port=port, timeout=timeout)


def owned_listeners(pid, port):
    """Require both bound sockets to be owned by this exact live child."""
    fd = pathlib.Path(f'/proc/{pid}/fd')
    inodes = set()
    for path in fd.iterdir():
        try:
            target = os.readlink(path)
        except FileNotFoundError:
            continue
        if target.startswith('socket:['):
            inodes.add(target[8:-1])
    address = f'0100007F:{port:04X}'
    for proto, state in [('tcp', '0A'), ('udp', '07')]:
        rows = pathlib.Path(f'/proc/{pid}/net/{proto}').read_text().splitlines()[1:]
        if not any(r[1] == address and r[3] == state and r[9] in inodes
                   for r in map(str.split, rows)):
            return False
    return True


def main(self_test=False):
    if not __debug__:
        raise SystemExit('BLOCKED: Python assertions disabled')
    if os.geteuid() == 0:
        raise SystemExit('BLOCKED: run as ordinary user')
    if not self_test:
        executable = shutil.which('dnsdist')
        if not executable:
            raise SystemExit('BLOCKED: dnsdist binary unavailable')
        version = subprocess.run([executable, '--version'], capture_output=True, text=True, timeout=10, check=True)
        info = version.stdout + version.stderr
        print(info, flush=True)
        if not re.search(r'\bdnsdist 2\.0\.10(?:\s|$)', info):
            raise SystemExit('BLOCKED: exact dnsdist 2.0.10 required')
    errors = queue.Queue()
    with contextlib.ExitStack() as stack:
        td = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='c06-')))
        udp = stack.enter_context(UDPServer(('127.0.0.1', 0), UDP))
        tcp = stack.enter_context(TCPServer(udp.server_address, TCP))
        for server in (udp, tcp):
            server.errors = errors
            thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .05}, daemon=True)
            thread.start()
            stack.callback(thread.join, 2)
            stack.callback(server.shutdown)
        reg = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
        reg.bind(str(td/'reg'))
        reg.settimeout(3)
        reply = str(td/'reply')
        seen = set()

        def health(proc=None):
            if not errors.empty():
                raise RuntimeError('synthetic upstream failed') from errors.get()
            if proc is not None:
                assert proc.poll() is None, ('frontend died', proc.returncode)

        def request(q):
            msg = reg.recv(65547)
            token, wire = msg.split(b':', 1)
            assert re.fullmatch(rb'\d{10}', token) and token not in seen, token
            seen.add(token)
            r = dns.message.from_wire(wire)
            # dnsdist may rewrite transaction ID on its upstream leg.
            r.id = q.id
            check_response(q, r, not bool(r.flags & dns.flags.TC))
            print('REGISTRAR', token.decode(), q.question[0].name, [str(rr) for rr in r.answer], flush=True)
            return token, wire

        def send(record, verdict=b'ACK'):
            token, wire = record
            reg.sendto(token + b':' + verdict + b':' + wire, reply)
            print('SEND', token.decode(), verdict.decode(), flush=True)

        if self_test:
            assert owned_listeners(os.getpid(), udp.server_address[1])
            assert not owned_listeners(os.getpid(), 1)
            with stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)) as peer:
                peer.bind(reply)
                peer.settimeout(1)
                for transport in ('udp', 'tcp'):
                    for mode in ('multi', 'cname', 'edns', 'tc', 'wide'):
                        q = make_query(mode + '.match.test.')
                        check_response(q, lookup(q, udp.server_address[1], transport), transport == 'tcp')
                q = make_query('multi.match.test.')
                wire = expected(q).to_wire()
                peer.sendto(b'0000000001:' + wire, str(td/'reg'))
                send(request(q))
                assert peer.recv(65547) == b'0000000001:ACK:' + wire
                health()
                errors.put(ValueError('synthetic failure'))
                try:
                    health()
                except RuntimeError as err:
                    assert isinstance(err.__cause__, ValueError)
                else:
                    raise AssertionError('worker failure not propagated')
                with subprocess.Popen([sys.executable, '-c', 'pass']) as child:
                    child.wait(timeout=3)
                    try:
                        health(child)
                    except AssertionError:
                        pass
                    else:
                        raise AssertionError('dead child accepted')
                print('PASS: synthetic UDP/TCP, registrar, ownership and error propagation (no dnsdist)', flush=True)
            return

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u, socket.socket() as t:
            u.bind(('127.0.0.1', 0))
            port = u.getsockname()[1]
            t.bind(('127.0.0.1', port))
        assert port >= 1024
        env = dict(os.environ, C06_FRONTEND=str(port), C06_UPSTREAM=str(udp.server_address[1]),
                   C06_REGISTRAR=str(td/'reg'), C06_REPLY=reply)
        log = stack.enter_context((td/'dnsdist.log').open('w+'))
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)
        stack.callback(pool.shutdown, wait=True, cancel_futures=True)
        proc = subprocess.Popen([executable, '--supervised', '-C', str(pathlib.Path(__file__).with_suffix('.lua').resolve())],
                                cwd=td, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        completed = False
        def stop():
            unexpected_exit = proc.poll()
            if unexpected_exit is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
            log.seek(0)
            events = log.read()
            print('--- dnsdist diagnostics ---\n' + events, flush=True)
            if completed:
                assert unexpected_exit is None, ('unexpected frontend exit before cleanup', unexpected_exit)
                health()
                for event in ('SUSPENDED', 'REGISTRATION_SENT', 'SEND_FAILED', 'ACK_RECEIVED',
                              'NACK_RECEIVED', 'STALE_ACK', 'BAD_ACK', 'RESPONSE_RESTORED', 'CALLBACK_FAILED', 'GC_DONE', 'CLASSIFIER_LIMITATION',
                              'OVERLAY_A - multi.match.test. 192.0.2.30', 'OVERLAY_A - multi.match.test. 192.0.2.31'):
                    assert event in events, ('missing event', event)
                assert 'OVERLAY_A - ns.match.test.' not in events, 'unrelated Additional inspected as Answer'
                print('PASS: dnsdist publication scenarios (not native routing or classifier)', flush=True)
        stack.callback(stop)

        def alive():
            health(proc)
            assert owned_listeners(proc.pid, port), 'frontend listener ownership lost'
            for transport in ('udp', 'tcp'):
                q = make_query(secrets.token_hex(4) + '.other.test.')
                check_response(q, lookup(q, port, transport), transport == 'tcp')
            health(proc)

        until = time.monotonic() + 10
        while time.monotonic() < until:
            health(proc)
            if owned_listeners(proc.pid, port) and pathlib.Path(reply).is_socket():
                break
            time.sleep(.05)
        else:
            raise RuntimeError('owned frontend not ready')
        alive()
        q = make_query('notmatch.test.')
        check_response(q, lookup(q, port, 'udp'), False)
        assert not select.select([reg], [], [], .05)[0], 'nonmatching query registered'

        def start(mode, transport, ident=4242):
            q = make_query(mode + '.match.test.', ident)
            return q, pool.submit(lookup, q, port, transport)

        def finish(pair, transport, success=True, drop=False):
            q, future = pair
            try:
                r = future.result(timeout=4)
            except (dns.exception.Timeout, EOFError):
                if not drop:
                    raise
            else:
                if success:
                    check_response(q, r, transport == 'tcp')
                else:
                    assert q.is_response(r) and r.rcode() == dns.rcode.SERVFAIL, (q, r)
                    assert not (r.answer or r.authority or r.additional), r
            alive()
            print('PASS', transport, q.question[0].name, flush=True)

        for transport in ('udp', 'tcp'):
            for mode in ('ack', 'gc', 'multi', 'cname', 'edns', 'wide', 'duplicate') + (('large',) if transport == 'tcp' else ()):
                pair = start(mode, transport)
                record = request(pair[0])
                assert not pair[1].done(), 'published before ACK'
                send(record)
                finish(pair, transport)
                if mode == 'duplicate':
                    send(record)
            for mode, verdict in [('nack', b'NACK'), ('timeout', None), ('malformed', b'ACK!')]:
                pair = start(mode, transport)
                record = request(pair[0])
                if verdict:
                    send(record, verdict)
                finish(pair, transport, False)
            finish(start('callback-before', transport), transport, False, drop=True)
            finish(start('callback-after', transport), transport, False)
            # Native expiry already observed; late ACK must not release another object.
            late = start('late', transport)
            old = request(late[0])
            finish(late, transport, False)
            other = start('replacement', transport)
            new = request(other[0])
            send(old)
            send((b'4294967295', new[1]))
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as foreign:
                foreign_path = td / 'foreign'
                foreign.bind(str(foreign_path))
                foreign.sendto(new[0] + b':ACK:' + new[1], reply)
            foreign_path.unlink()
            time.sleep(.05)
            assert not other[1].done(), 'wrong ACK released pending response'
            send(new)
            finish(other, transport)
            wrong = start('replacement', transport)
            wrong_record = request(wrong[0])
            send((wrong_record[0], old[1]))  # correct ID but wrong wire -> safe failure
            finish(wrong, transport, False)
            # Same client transaction ID; deterministic out-of-order acknowledgement.
            a = start('delay', transport)
            ar = request(a[0])
            b = start('multi', transport)
            br = request(b[0])
            assert not a[1].done() and not b[1].done()
            send(br)
            finish(b, transport)
            time.sleep(.10)
            alive()
            assert not a[1].done(), 'other ACK released delayed response'
            send(ar)
            finish(a, transport)
        q = make_query('tc.match.test.')
        check_response(q, lookup(q, port, 'udp'), False)
        pair = start('tc', 'tcp')
        send(request(pair[0]))
        finish(pair, 'tcp')
        # Peer disappears: no arbitrary socket exception is counted as a pass.
        reg.close()
        for transport in ('udp', 'tcp'):
            finish(start('ack', transport), transport, False)
        health(proc)
        completed = True


if __name__ == '__main__':
    main('--self-test' in sys.argv)
