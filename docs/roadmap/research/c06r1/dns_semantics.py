"""Research-only wire fixtures, not a classifier or a routing test."""
import unittest
import dns.message
import dns.name
import dns.flags
import dns.rcode
import dns.rrset


def response(qtype='A', answers=(), additional=(), rcode=0, tc=False):
    q = dns.message.make_query('work.example.', qtype, use_edns=0)
    r = dns.message.make_response(q)
    for section, records in ((r.answer, answers), (r.additional, additional)):
        for owner, ttl, kind, *data in records:
            section.append(dns.rrset.from_text(owner, ttl, 'IN', kind, *data))
    r.set_rcode(rcode)
    if tc:
        r.flags |= dns.flags.TC
    parsed = dns.message.from_wire(r.to_wire())
    assert q.is_response(parsed)
    return parsed


class WireFixtures(unittest.TestCase):
    def test_a_multi_ttl_zero(self):
        r = response(answers=[('work.example.', 0, 'A', '192.0.2.1', '192.0.2.2')])
        self.assertEqual(r.answer[0].ttl, 0)
        self.assertEqual({x.address for x in r.answer[0]}, {'192.0.2.1', '192.0.2.2'})

    def test_full_chain(self):
        r = response(answers=[('work.example.', 60, 'CNAME', 'a.example.'),
                              ('a.example.', 60, 'CNAME', 'cdn.example.net.'),
                              ('cdn.example.net.', 60, 'A', '192.0.2.3')])
        self.assertEqual(str(r.answer[0][0].target), str(r.answer[1].name))
        self.assertEqual(str(r.answer[1][0].target), str(r.answer[2].name))
        self.assertEqual(r.answer[2][0].address, '192.0.2.3')

    def test_compressed_cname_rdata(self):
        r = response(answers=[('work.example.', 60, 'CNAME', 'cdn.example.'),
                              ('cdn.example.', 60, 'A', '192.0.2.3')])
        wire = r.to_wire()
        # The suffix example. starts at offset 17 in this synthetic question.
        offset = wire.index(b'\x03cdn\xc0\x11')
        target, consumed = dns.name.from_wire(wire, offset)
        self.assertEqual(str(target), 'cdn.example.')
        self.assertEqual(consumed, 6)
        # A detached RDATA string cannot resolve the pointer into the packet.
        with self.assertRaises(dns.exception.DNSException):
            dns.name.from_wire(wire[offset:offset+consumed], 0)

    def test_alias_only_and_cached_target_counterexample(self):
        r = response(answers=[('work.example.', 60, 'CNAME', 'cdn.example.net.')])
        cached = {'cdn.example.net.': '192.0.2.3'}  # hypothetical client cache
        self.assertEqual(cached[str(r.answer[0][0].target)], '192.0.2.3')
        self.assertFalse(any(rr.rdtype == dns.rdatatype.A for rr in r.answer))

    def test_https_alias_mode(self):
        r = response('HTTPS', [('work.example.', 60, 'HTTPS', '0 cdn.example.net.')])
        self.assertEqual(r.answer[0][0].priority, 0)
        self.assertEqual(str(r.answer[0][0].target), 'cdn.example.net.')

    def test_https_service_mode_hints_not_exhaustive(self):
        r = response('HTTPS', [('work.example.', 60, 'HTTPS', '1 cdn.example.net. ipv4hint=192.0.2.4')])
        rd = r.answer[0][0]
        self.assertEqual(tuple(rd.params[4].addresses), ('192.0.2.4',))
        self.assertNotIn('192.0.2.3', rd.params[4].addresses)  # possible cached target address

    def test_svcb_same_name(self):
        r = response('SVCB', [('work.example.', 60, 'SVCB', '1 . ipv4hint=192.0.2.5')])
        self.assertEqual(str(r.answer[0][0].target), '.')

    def test_dname(self):
        r = response(answers=[('example.', 60, 'DNAME', 'other.example.'),
                              ('work.example.', 60, 'CNAME', 'work.other.example.')])
        self.assertEqual(str(r.answer[0][0].target), 'other.example.')

    def test_unrelated_additional_edns(self):
        r = response(answers=[('work.example.', 60, 'A', '192.0.2.6')],
                     additional=[('unrelated.example.', 60, 'A', '192.0.2.7')])
        self.assertEqual(r.edns, 0)
        self.assertEqual(str(r.additional[0].name), 'unrelated.example.')

    def test_aaaa(self):
        r = response('AAAA', [('work.example.', 60, 'AAAA', '2001:db8::1')])
        self.assertEqual(r.answer[0][0].address, '2001:db8::1')

    def test_negative(self):
        for code in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN, dns.rcode.SERVFAIL):
            with self.subTest(code=code):
                r = response(rcode=code)
                self.assertEqual(r.rcode(), code)
                self.assertFalse(r.answer)

    def test_truncation_and_malformed(self):
        r = response(answers=[('work.example.', 60, 'A', '192.0.2.8')], tc=True)
        self.assertTrue(r.flags & dns.flags.TC)
        with self.assertRaises(dns.exception.DNSException):
            dns.message.from_wire(r.to_wire()[:-1])

    def test_suffix_boundary(self):
        suffix = dns.name.from_text('example.')
        self.assertTrue(dns.name.from_text('WORK.example.').is_subdomain(suffix))
        self.assertFalse(dns.name.from_text('notexample.').is_subdomain(suffix))


if __name__ == '__main__':
    unittest.main(verbosity=2)
