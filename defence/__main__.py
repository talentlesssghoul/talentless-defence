"""Small CLI. Only the explicit refresh command may use the network."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import time

from . import reputation as r


def sample(end):
    for minute in (0, 5, 10, 15):
        stamp = time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(end - 1200 + minute * 60))
        for addr, status, count in [('8.0.0.1', 403, 5), ('8.0.0.2', 200, 1)]:
            for _ in range(count):
                yield f'{stamp} {addr} GET /api/example {status} 0'.encode()


def snapshot(path):
    with path.open('rb') as f:
        raw = f.read(3 * r.LIMIT + 1)
    if len(raw) > 3 * r.LIMIT:
        raise ValueError('oversize')
    return json.loads(raw)


def run(args):
    now = int(time.time())
    root = args.cache
    drop, abuse = root / 'drop.json', root / 'abuse.json'
    if args.command == 'refresh':
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if args.feed == 'drop':
            return r.update(drop, r.download, now)
        return r.refresh_abuse(abuse, r.fetch_abuse(), now)

    stats = Counter()
    index, ips = {4: [], 6: []}, None
    if args.command == 'demo':
        end = 1800
        rows = sample(end)
        prefix = b'/api/'
    else:
        end = args.end if args.end is not None else now // r.WINDOW * r.WINDOW
        prefix = args.prefix.encode()
        if not prefix.startswith(b'/'):
            raise ValueError('prefix')
        rows = r.lines(args.log, stats, end - 2 * r.WINDOW)
        for name, path in [('drop', drop), ('abuse', abuse)]:
            try:
                doc = snapshot(path)
                if name == 'drop':
                    index = r.ranges(r.decode(doc, now))
                else:
                    _, ips = r.abuse_list(doc, now)
                stats[name + '_available'] = 1
            except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError):
                stats[name + '_available'] = 0
    out = r.report(rows, index, end, stats, ips, prefix=prefix,
                   require_traffic=args.command == 'observe' and args.require_traffic)
    if not stats.get('drop_available'):
        out.pop('drop', None)
        out.pop('both', None)
    return out


def main():
    parser = argparse.ArgumentParser(prog='talentless-defence')
    parser.add_argument('--cache', type=Path, default=Path.home() / '.cache/talentless-defence')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', help='run synthetic traffic offline')
    refresh = commands.add_parser('refresh', help='download a threat intelligence snapshot')
    refresh.add_argument('feed', choices=['drop', 'abuse'])
    observe = commands.add_parser('observe', help='read a local access log offline')
    observe.add_argument('log', type=Path)
    observe.add_argument('--require-traffic', action='store_true',
                         help='exit 2 without risk buckets if no eligible request reached the final window')
    observe.add_argument('--prefix', default='/api/')
    observe.add_argument('--end', type=int, help='exclusive window end in Unix seconds')
    try:
        out = run(parser.parse_args())
    except Exception as exc:
        # Do not reveal source rows, request headers or paths on failure.
        print('Defence failed:', type(exc).__name__, file=sys.stderr)
        return 1
    print(json.dumps(out, sort_keys=True))
    return 2 if out.get('risk_incomplete') else 0


if __name__ == '__main__':
    sys.exit(main())
