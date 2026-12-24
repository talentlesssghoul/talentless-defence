// @ts-check
// Positive policy for the regular authenticated router. Never interpret prose
// as SQL or HTML. These checks have no storage or network dependencies.
import { isIP } from 'node:net';
import { createHmac, randomBytes } from 'node:crypto';

const single = new Set(['content-type', 'content-length', 'content-encoding', 'x-api-key', 'authorization', 'x-real-ip', 'host']);
const override = new Set(['x-http-method-override', 'x-method-override', 'x-http-method']);

/** @param {import('node:http').IncomingMessage} req @param {boolean} binary */
export function envelope(req, binary) {
  const seen = new Set();
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    const name = req.rawHeaders[i].toLowerCase();
    if (override.has(name)) return 'override';
    if (!single.has(name)) continue;
    if (seen.has(name)) return 'duplicate';
    seen.add(name);
  }
  const h = req.headers;
  if (h['content-encoding'] && h['content-encoding'].toLowerCase() !== 'identity') return 'encoding';
  if (!h['transfer-encoding'] && !Number(h['content-length'])) return '';
  if (req.method === 'GET' || req.method === 'HEAD') return 'body';
  if (!binary && !/^application\/json(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i.test(h['content-type'] || '')) return 'mime';
  return '';
}

/** Limit container depth, total work and dangerous keys, without walking string contents.
 * @param {unknown} root */
export function structure(root) {
  let left = 16384;
  /** @param {unknown} value @param {number} depth @returns {string} */
  function visit(value, depth) {
    if (--left < 0) return 'nodes';
    if (typeof value === 'number' && !Number.isFinite(value)) return 'number';
    if (value === null || typeof value !== 'object') return '';
    if (depth > 16) return 'depth';
    for (const k in value) {
      if (!Object.hasOwn(value, k)) continue;
      if (k === '__proto__' || k === 'prototype' || k === 'constructor') return 'key';
      if (k.length > 256 || /[\u0000-\u001f]/.test(k)) return 'key';
      const issue = visit(/** @type {Record<string,unknown>} */ (value)[k], depth + 1);
      if (issue) return issue;
    }
    return '';
  }
  return visit(root, 1);
}

/** @param {Map<string,any>} table @param {string} key @param {any} value */
function put(table, key, value, max = 4096) {
  table.delete(key);
  if (table.size >= max) table.delete(table.keys().next().value ?? '');
  table.set(key, value);
  return value;
}

export function guard(clock = () => performance.now()) {
  const secret = randomBytes(32);
  /** @param {string} value */
  const tag = value => createHmac('sha256', secret).update(value).digest('base64url').slice(0, 22);
  /** @type {Map<string,{score:number,last:number}>} */
  const ips = new Map();
  /** @type {Map<string,{until:number,tokens:Set<string>,last?:string}>} */
  const accounts = new Map();
  /** @type {Record<string,number>} */
  let counts = {};
  /** @param {string} k */
  const inc = k => { counts[k] = (counts[k] || 0) + 1; };
  return {
    // Never look up an IP on a successful request. Only rejected requests
    // affect the score. Shared NAT cannot lock out a valid session.
    /** @param {string} ip @param {'route'|'protocol'} reason @param {boolean} enforce */
    failed(ip, reason, enforce = false) {
      if (!['route', 'protocol'].includes(reason)) throw new TypeError('invalid failure category');
      if (!isIP(ip)) return false;
      const key = tag(Number(enforce) + ':' + ip), t = clock(), last = ips.get(key);
      const old = last ? Math.max(0, last.score - (t - last.last) / 10000) : 0;
      const score = Math.min(60, old + (reason === 'protocol' ? 3 : 1));
      put(ips, key, { score, last: t });
      inc('ip.' + reason);
      if (score < 20) return false;
      inc('ip.hot');
      return true;
    },
    /** @param {string} reason @param {boolean} enforce */
    inspect(reason, enforce = false) {
      if (!['', 'override', 'duplicate', 'encoding', 'body', 'mime', 'nodes', 'number', 'depth', 'key'].includes(reason)) {
        throw new TypeError('invalid inspection category');
      }
      inc('http.' + (reason || 'ok'));
      if (reason && enforce) inc('http.refused');
      return !!reason && enforce;
    },
    // Only distinct ids outside this account's authorized set. Never ask
    // whether the target exists. Rechecking a stale batch costs no more slots.
    /** @param {number} uid @param {string[]} ids @param {boolean} enforce */
    bulk(uid, ids, enforce = false) {
      if (!ids.length) return false;
      const t = clock(), key = tag('u:' + Number(enforce) + ':' + uid);
      let row = accounts.get(key);
      if (!row || t >= row.until) {
        row = { until: t + 60000, tokens: new Set() };
        put(accounts, key, row, 1024);
      }
      // Cheap path for the usual case: repeated refresh of an unchanged batch.
      const batch = tag('b:' + key + ':' + JSON.stringify(ids));
      if (row.last === batch) return false;
      let changed = false;
      for (const pid of ids) {
        const token = tag(key + ':' + pid);
        if (row.tokens.has(token)) continue;
        if (row.tokens.size >= 120) {
          inc('bulk.over');
          if (enforce) inc('bulk.refused');
          return enforce;
        }
        row.tokens.add(token);
        changed = true;
      }
      row.last = batch;
      if (changed) inc('bulk.changed');
      return false;
    },
    drain() {
      const t = clock();
      for (const [k, row] of ips) if (t - row.last >= 600000) ips.delete(k);
      for (const [k, row] of accounts) if (t >= row.until) accounts.delete(k);
      const result = counts;
      counts = {};
      return result;
    },
  };
}
