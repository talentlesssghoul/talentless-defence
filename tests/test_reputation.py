import collections
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest

from defence import reputation as r


def feed(v, now=1000000):
    rows = [f'8.{i // 256}.{i % 256}.0/24' if v == 4 else f'2606:{i:x}::/32'
            for i in range(500 if v == 4 else 25)]
    data = ''.join(json.dumps(dict(cidr=net)) + '\n' for net in rows)
    return (data + json.dumps(dict(type='metadata', records=len(rows), size=len(data),
                                   timestamp=now, copyright='Spamhaus')) + '\n').encode()


class Reputation(unittest.TestCase):
    def test_atomic(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'drop'
            self.assertEqual(r.update(p, feed, 1000000), dict(v4=500, v6=25))
            first = p.read_bytes()
            for broken in (feed(6)[:-10], feed(4), feed(6, 999999), feed(6, 1),
                           feed(6, 2000000), feed(6).replace(b'/32', b'/12')):
                with self.assertRaises(ValueError):
                    r.update(p, lambda v: feed(v, 1000001) if v == 4 else broken, 1000001)
                self.assertEqual(first, p.read_bytes())
            with self.assertRaises(ValueError):
                r.decode(json.loads(first), 1000001 + r.MAX_AGE)

    def test_ranges(self):
        idx = r.ranges({v: r.parse(feed(v), v, 1000000) for v in (4, 6)})
        for addr in ('8.0.0.0', '8.1.243.255', '2606:18::1'):
            self.assertTrue(r.listed(idx, ipaddress.ip_address(addr)))
        for addr in ('7.255.255.255', '8.1.244.0', '2606:19::1'):
            self.assertFalse(r.listed(idx, ipaddress.ip_address(addr)))

    def test_windows(self):
        row = b'1970-01-01T00:10:00+00:00 8.0.0.1 GET /api/private 429 0 rt=0 "secret"\n'
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'access'
            (p.parent / 'access.1').write_bytes(row * 9)
            p.write_bytes(row.replace(b'8.0.0.1', b'::ffff:8.0.0.1') +
                          row.replace(b'00:10:', b'00:20:') + row.replace(b'/api/', b'/') +
                          row.replace(b'8.0.0.1', b'127.0.0.1') + row.replace(b'8.0.0.1', b'1.1.1.1') +
                          row.replace(b'8.0.0.1', b'2606:1::1') + b'bad\n')
            stats = collections.Counter()
            idx = r.ranges({v: r.parse(feed(v), v, 1000000) for v in (4, 6)})
            self.assertEqual(r.report(r.lines(p, stats, 600), idx, 1200, stats),
                             dict(requests=12, addresses=3, drop=2, repeated=1,
                                  both=1, end=1200, invalid=1, excluded=1, risk_incomplete=1))

    def test_abuse_cache(self):
        def sample(stamp):
            return json.dumps({'meta': {'generatedAt': stamp},
                               'data': [{'ipAddress': str(ipaddress.ip_address(0x08000000 + n)),
                                         'abuseConfidenceScore': 100} for n in range(5000)]}).encode()

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'list'
            raw = sample('2026-12-24T13:00:00+00:00')
            now = 1798117200
            self.assertEqual(r.refresh_abuse(p, raw, now)['addresses'], 5000)
            first = p.read_bytes()
            for bad in (b'{}', raw[:-2], raw.replace(b'100}', b'99}', 1),
                        raw.replace(b'8.0.0.1"', b'8.0.0.2"', 1),
                        sample('2026-12-24T12:00:00Z'), sample('2026-12-25T00:00:00Z')):
                with self.assertRaises((ValueError, KeyError)):
                    r.refresh_abuse(p, bad, now)
                self.assertEqual(p.read_bytes(), first)
            with self.assertRaises(ValueError):
                r.abuse_list(json.loads(first), now + 36 * 3600 + 1)

    def test_signal_only(self):
        row = b'1970-01-01T00:10:00+00:00 8.0.0.1 GET /api/x 403 0 rt=0'
        signals = set()
        ip = ipaddress.ip_address('8.0.0.1')
        report = r.report([row] * 10 + [row.replace(b'8.0.0.1', b'1.1.1.1')],
                          {4: [], 6: []}, 1200, collections.Counter(), {ip},
                          lambda addresses, *_: signals.update(addresses))
        self.assertEqual(signals, {ip})
        self.assertEqual(report['abuse_repeated'], 1)
        self.assertNotIn(str(ip), str(report))

    def test_accumulation_and_recovery(self):
        burst, ok, idle = (5, 5, 0), (3, 0, 3), (0, 0, 0)
        self.assertEqual(r.behavior([burst] * 4), 100)
        self.assertEqual(r.behavior([(5000, 5000, 0)]), 25)
        self.assertEqual(r.behavior([burst, burst, ok, ok]), 20)
        self.assertEqual(r.behavior([burst, burst, idle, idle]), 40)
        self.assertEqual(r.behavior([burst, ok, ok, ok]), 0)
        self.assertEqual(r.behavior([(11, 5, 6)]), 0)
        self.assertEqual(r.profile(0, True, True), 20)
        self.assertEqual(r.profile(100, True, True, True), 100)

    def test_replay(self):
        ip = ipaddress.ip_address('8.0.0.1')
        def row(minute, code=429):
            return f'1970-01-01T00:{minute:02}:00+00:00 {ip} GET /api/a {code} 0 rt=0'.encode()
        rows = sum(([row(t)] * 5 for t in (0, 5, 10)), []) + [row(15, 200)]
        def replay(data, mode=None, end=1200):
            return r.report(data, {4: [], 6: []}, end, collections.Counter(), {ip},
                            lambda *_: {ip: mode})
        first = replay(rows)
        self.assertEqual(first, replay(reversed(rows)))
        self.assertEqual(first['requests'], 6)
        self.assertEqual(first['risk_high'], 1)
        self.assertNotIn(str(ip), str(first))
        shared = replay(rows, 'shared')
        self.assertEqual((shared['risk_shared'], shared['risk_high']), (1, 0))
        fewer = rows[5:]
        self.assertEqual(replay(fewer)['risk_medium'], 1)
        self.assertEqual(replay(fewer[5:], 'overlap')['risk_medium'], 1)
        self.assertEqual(replay(fewer[5:])['risk_low'], 1)
        self.assertEqual(replay(rows + [row(25, 200)], end=1800)['risk_high'], 0)
        self.assertNotIn('risk_high', replay(rows + [b'bad']))
