"""Offline observation only. DROP data © The Spamhaus Project SLU, https://www.spamhaus.org/drop/terms/"""
import bisect
import datetime
import ipaddress
import http.client
from contextlib import closing
import json
import os
from pathlib import Path
import tempfile

LIMIT = 4_000_000
MAX_AGE = 96 * 3600
WINDOW = 600
TAIL = 16 * 1024 * 1024


def parse(raw, version, now):
    if not raw or len(raw) > LIMIT:
        raise ValueError('size')
    rows = raw.splitlines(keepends=True)
    meta = json.loads(rows.pop())
    if (meta['type'] != 'metadata' or meta['records'] != len(rows)
            or meta['size'] != sum(map(len, rows)) or 'Spamhaus' not in meta['copyright']
            or type(meta['timestamp']) is not int or not -300 <= now - meta['timestamp'] <= MAX_AGE):
        raise ValueError('metadata')
    networks = set()
    for row in rows:
        net = ipaddress.ip_network(json.loads(row)['cidr'])
        if net.version != version or net.prefixlen < (10 if version == 4 else 24):
            raise ValueError('network')
        networks.add(net)
    if len(networks) < (500 if version == 4 else 25):
        raise ValueError('short feed')
    return meta['timestamp'], networks


def decode(pair, now):
    return {v: parse(pair[str(v)].encode(), v, now) for v in (4, 6)}


def update(path, fetch, now):
    pair = {str(v): fetch(v).decode('utf8') for v in (4, 6)}
    parsed = decode(pair, now)
    if path.exists():
        try:
            old = decode(json.loads(path.read_bytes()), now)
        except (ValueError, KeyError, TypeError, AttributeError):
            old = None
        if old and any(parsed[v][0] < old[v][0] or len(parsed[v][1]) < len(old[v][1]) / 2
                       for v in parsed):
            raise ValueError('regression')
    atomic(path, pair)
    return {f'v{v}': len(nets) for v, (_, nets) in parsed.items()}


def atomic(path, pair):
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False) as f:
        try:
            json.dump(pair, f)
            f.flush()
            os.fsync(f.fileno())
            os.fchmod(f.fileno(), 0o600)
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)


def download(v):
    with closing(http.client.HTTPSConnection('www.spamhaus.org', timeout=30)) as c:
        c.request('GET', f'/drop/drop_v{v}.json')
        response = c.getresponse()
        if response.status != 200:
            raise ValueError('response')
        return response.read(LIMIT + 1)


def ranges(parsed):
    return {v: sorted((int(n.network_address), int(n.broadcast_address))
                      for n in ipaddress.collapse_addresses(nets))
            for v, (_, nets) in parsed.items()}


def listed(index, addr):
    group = index[addr.version]
    x = int(addr)
    pos = bisect.bisect_right(group, (x, 1 << 128)) - 1
    return pos >= 0 and x <= group[pos][1]


def lines(path, stats, start):
    # Read a bounded tail, including the previous file across midnight.
    seen = set()
    for file in (path, path.with_name(path.name + '.1')):
        try:
            stream = file.open('rb')
        except FileNotFoundError:
            if file == path:
                raise
            return
        with stream:
            stat = os.fstat(stream.fileno())
            if stat.st_ino in seen:
                continue
            seen.add(stat.st_ino)
            stream.seek(max(0, stat.st_size - TAIL))
            truncated = bool(stream.tell())
            if truncated:
                stream.readline(TAIL)
            chunk = stream.read(TAIL).splitlines()
            if chunk:
                try:
                    first = datetime.datetime.fromisoformat(chunk[0].partition(b' ')[0].decode('ascii')).timestamp()
                except (ValueError, OverflowError, OSError):
                    first = start
                yield from chunk
                if first < start - 60:
                    return
                if truncated:
                    stats['partial'] = 1
                    return


def behavior(buckets):
    """Replay four five-minute bins. Count a burst once, regardless of its volume."""
    points = 0
    for hits, errors, ok in buckets:
        if errors >= 5 and errors * 2 >= hits:
            points += 25
        elif not errors and ok:
            points -= 15
        elif not hits:
            points -= 5
        points = min(100, max(0, points))
    return points


def profile(points, drop, abuse, overlap=False):
    # Snapshot evidence is applied once, never once per request or time bin.
    return min(100, points + 10 * drop + 10 * abuse + 20 * overlap)


def report(rows, index, end, stats, abuse=None, correlate=None, prefix=b'/api/', *, require_traffic=False):
    visits = {}
    for row in rows:
        try:
            stamp = row.partition(b" ")[0]
            moment = datetime.datetime.fromisoformat(stamp.decode('ascii'))
            if moment.tzinfo is None:
                raise ValueError('timezone')
            t = moment.timestamp()
            if not end - 2 * WINDOW <= t < end:
                continue
            _, ip, method, uri, status, rest = row.split(None, 5)
            if not status.isdigit() or not 100 <= int(status) <= 599:
                raise ValueError('status')
            if not uri.startswith(prefix):
                continue
            addr = ipaddress.ip_address(ip.decode('ascii'))
            addr = getattr(addr, 'ipv4_mapped', None) or addr
            if not addr.is_global or addr.is_multicast:
                stats['excluded'] += 1
                continue
            if addr not in visits and len(visits) >= 50000:
                stats['overflow'] += 1
                continue
            if addr not in visits:
                visits[addr] = [[0, 0, 0] for _ in range(4)]
            bucket = int((t - (end - 2 * WINDOW)) // (WINDOW // 2))
            counts = visits[addr][bucket]
            counts[0] += 1
            counts[2] += status.startswith(b'2')
            counts[1] += status in (b'401', b'403', b'429', b'444')
        except (ValueError, OverflowError, OSError):
            stats['invalid'] += 1
    candidates = {}
    for addr, bins in visits.items():
        hits = bins[2][0] + bins[3][0]
        if not hits:
            continue
        errors = bins[2][1] + bins[3][1]
        stats['requests'] += hits
        stats['addresses'] += 1
        match = listed(index, addr)
        repeated = errors >= 10 and 2 * errors >= hits
        stats['drop'] += match
        stats['repeated'] += repeated
        stats['both'] += match and repeated
        hit = abuse is not None and addr in abuse
        if abuse is not None:
            stats['abuse'] += hit
            stats['abuse_repeated'] += hit and repeated
        points = behavior(bins)
        if hit or match or repeated or points:
            candidates[addr] = (points, match, hit)
    evidence = (correlate(set(candidates), end, stats) or {}) if correlate else {}
    # A populated lookback window alone says nothing about the final reporting window.
    if require_traffic and not stats.get('requests'):
        stats['traffic_missing'] = 1
    incomplete = ('partial', 'overflow', 'invalid', 'account_unavailable', 'account_overflow', 'traffic_missing')
    if any(stats.get(k) for k in incomplete):
        stats['risk_incomplete'] = 1
    else:
        stats.update({'risk_low': 0, 'risk_medium': 0, 'risk_high': 0, 'risk_shared': 0})
        for addr, inputs in candidates.items():
            kind = evidence.get(addr)
            if kind == 'shared':
                stats['risk_shared'] += 1
                continue
            score = profile(*inputs, overlap=kind == 'overlap')
            if score:
                stats['risk_high' if score >= 70 else 'risk_medium' if score >= 40 else 'risk_low'] += 1
    return dict(stats, end=end)


def abuse_list(doc, now):
    stamp = datetime.datetime.fromisoformat(doc['meta']['generatedAt'].replace('Z', '+00:00'))
    if stamp.tzinfo is None or not -300 <= now - stamp.timestamp() <= 36 * 3600:
        raise ValueError('age')
    if not 5000 <= len(doc['data']) <= 10000:
        raise ValueError('length')
    ips = set()
    for row in doc['data']:
        ip = ipaddress.ip_address(row['ipAddress'])
        if row['abuseConfidenceScore'] != 100 or not ip.is_global or ip.is_multicast:
            raise ValueError('record')
        ips.add(ip)
    if len(ips) != len(doc['data']):
        raise ValueError('duplicate')
    return stamp.timestamp(), ips


def refresh_abuse(path, raw, now):
    if len(raw) > LIMIT:
        raise ValueError('oversize')
    doc = json.loads(raw)
    stamp, ips = abuse_list(doc, now)
    if path.exists():
        try:
            previous, old = abuse_list(json.loads(path.read_bytes()), now)
        except (ValueError, KeyError, TypeError, AttributeError):
            pass
        else:
            if stamp < previous or len(ips) < len(old) * 0.8:
                raise ValueError('regression')
    atomic(path, doc)
    return {'addresses': len(ips), 'generated': stamp}


def fetch_abuse():
    key = os.environ['ABUSEIPDB_KEY'].strip()
    # Fixed endpoint, no redirects, no user data, no retries on quota errors.
    with closing(http.client.HTTPSConnection('api.abuseipdb.com', timeout=25)) as c:
        c.request('GET', '/api/v2/blacklist?limit=10000', headers={'Key': key, 'Accept': 'application/json'})
        response = c.getresponse()
        if response.status != 200:
            raise ValueError('response')
        return response.read(LIMIT + 1)
