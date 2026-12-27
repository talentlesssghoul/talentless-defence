# Talentless Defence

Small tools for spotting bursts of rejected API requests. Inspect a local access log
with Python, or check HTTP requests inside a Node.js application. Both components
run independently using only their standard libraries.

## Field notes

- [I found two “bad” IPs. Who do I ban?](https://talentlesssghoul.github.io/talentless-defence/en/ip.html)
- [20 denials each. Why does one client score 45 and the other 100?](https://talentlesssghoul.github.io/talentless-defence/en/score.html) · interactive demo

## Разборы на русском

- [Нашел два «плохих» IP. А банить-то кого?](https://talentlesssghoul.github.io/talentless-defence/ip.html)
- [20 отказов, 20 отказов. Почему у одного 45 баллов, а у другого 100?](https://talentlesssghoul.github.io/talentless-defence/score.html) · интерактивный эксперимент

## Try it offline

From a checkout with Python 3.11 or newer, run

```sh
python3 -m defence demo
```

The demo replays a synthetic client with repeated denials alongside one with
successful requests. The report counts 12 requests, 2 addresses and 1 high score
in the final ten minutes. No files, account or network connection required.

## Read an access log

Use one whitespace-separated record per line. For example, an nginx log format
can use these fields in order.

```nginx
log_format defence '$time_iso8601 $remote_addr $request_method $uri $status $body_bytes_sent';
```

Use an address established by your trusted proxy configuration. Avoid logging
query strings, request bodies and authorization headers. Feed the command only
local files you control.

```sh
python3 -m defence observe access.log --prefix /api/
```

The default end is the most recent complete ten-minute boundary in UTC.
Use `--end UNIX_SECONDS` to replay a specific interval. The reader looks at the
last 16 MiB each of the file and its optional uncompressed .1 rotation. It
accepts up to 50,000 distinct public addresses and folds mapped IPv4 into IPv4.
Check source coverage yourself, especially for historical replays and rotated logs.
Empty input can mean missing data. Exit 0 indicates a completed report, 1 a runtime
failure, and 2 invalid arguments or incomplete results. Incomplete reports omit
risk buckets. No IP address or request path appears in a report.

### Catch an empty window

A dashboard that says “0 high scores” may have had no requests to evaluate. If your service normally gets traffic every ten minutes, opt into an explicit check.

```sh
python3 -m defence observe access.log --prefix /api/ --require-traffic
```

| Final ten minutes | Default behavior | With `--require-traffic` |
| --- | --- | --- |
| Valid rows match the prefix and address filters | Report as usual | Same report |
| No eligible rows, otherwise valid input | Exit 0 with zero buckets | Exit 2 with `traffic_missing: 1` and `risk_incomplete: 1`, no risk buckets |
| Malformed input rows | Exit 2, no risk buckets | Exit 2, no risk buckets |

The earlier ten minutes inform the score but cannot satisfy this check. A missing log file still returns 1. The flag cannot tell whether the service was idle, the filter was wrong or the collector stopped. Use it only where silence calls for investigation.

Try [the local replay](examples/window.py) from the repository root with `python3 examples/window.py`. It builds temporary logs and prints only aggregate results.

### Read the score

The tool replays four five-minute bins for each address active in the last
ten minutes. A bin with at least five 401, 403, 429 or 444 responses accounting
for at least half the requests adds 25. A bin with a 2xx and no such denials
subtracts 15. Silence subtracts 5. Other bins leave the score unchanged.
Each available reputation match adds 10 once. Scores stay between 0 and 100.
Low starts at 1, medium at 40 and high at 70. The library accepts a local
correlation callback returning `shared` to exclude known shared addresses or
`overlap` to add 20 for independent evidence. The CLI has no account database.

These are starting heuristics. Shared networks, expired sessions, missing logs
and changed feed snapshots affect results. A score cannot identify a person.
Validate against real traffic before making any access decision. The CLI never
enforces a policy and never persists profiles.

## Optional feeds

Only an explicit refresh contacts the provider. The provider sees the downloader's
egress IP. No observed addresses are submitted. Keep caches outside source control.
Use a dedicated cache per deployment and run refresh and observe as the same user.

```sh
python3 -m defence refresh drop
# Supply ABUSEIPDB_KEY via a secret manager before this optional command.
python3 -m defence refresh abuse
```

- [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) © The Spamhaus Project SLU.
  [Terms](https://www.spamhaus.org/drop/terms/). Fetch IPv4 and IPv6 together,
  at most once per hour. Snapshots expire after 96 hours.
- [AbuseIPDB](https://docs.abuseipdb.com/api/v2) uses the blacklist endpoint
  and consumes API quota. This adapter expects 5,000–10,000 unique public IPs
  with confidence 100. Snapshots expire after 36 hours.

The default cache is `~/.cache/talentless-defence`. Override it with
`--cache DIR` before the command. Validation runs before atomic replacement.
Missing or stale feeds set availability to 0. Behaviour analysis continues.
Feed data is excluded from this repository.

## Node.js request checks

Use Node.js 22 or newer. Import the module directly from the checkout.

```js
import { envelope, structure, guard } from './node/guard.mjs';

const observer = guard();
export function observe(req, parsedJson) {
  const issue = envelope(req, false) || structure(parsedJson);
  observer.inspect(issue);
}
export const takeCounts = () => observer.drain();
```

Invoke this example on JSON endpoints with a bounded body parser. Call
`takeCounts()` periodically to reset counters and discard expired entries.
Use `failed(ip, reason)` only for rejected requests with a trusted IP and
a fixed category (`route` or `protocol`). It returns a hot-address signal.
Use `bulk(uid, ids)` for bounded lists of IDs outside an authenticated user's
authorized set. Neither method sends a response. State is process-local.
Validate authorization and request size separately.

## Tests

```sh
python3 -B -m unittest discover -s tests
node --test node/guard.test.mjs
```

## License

[Apache-2.0](LICENSE). Third-party reputation data is not bundled. See [NOTICE](NOTICE).
