import { test } from 'node:test';
import assert from 'node:assert/strict';
import { envelope, guard, structure } from './guard.mjs';

test('HTTP shape, duplicate sensitive headers, binary and empty requests', () => {
  const req = (method, headers, binary = false) => envelope({ method, headers, rawHeaders: Object.entries(headers).flat() }, binary);
  assert.equal(req('POST', { 'content-length': '0' }), '');
  assert.equal(req('POST', { 'content-length': '9', 'content-type': 'application/json; charset="utf-8"' }), '');
  assert.equal(req('POST', { 'transfer-encoding': 'chunked' }), 'mime');
  assert.equal(req('POST', { 'content-length': '2', 'content-type': 'audio/mpeg' }, true), '');
  assert.equal(req('GET', { 'content-length': '2' }), 'body');
  assert.equal(req('POST', { 'content-encoding': 'gzip' }), 'encoding');
  assert.equal(req('POST', { 'x-http-method-override': 'PUT' }), 'override');
  assert.equal(req('GET', { 'X-Api-Key': 'private', 'x-api-key': 'private' }), 'duplicate');
});

test('structural budget admits telemetry and literal user text', () => {
  assert.equal(structure({ rows: Array.from({ length: 280 }, () => Array(15).fill(4)) }), '');
  assert.equal(structure({ text: 'constructor / привет / __proto__' }), '');
  assert.equal(structure(JSON.parse('{"x":{"__proto__":{}}}')), 'key');
  assert.equal(structure({ x: Infinity }), 'number');
  assert.equal(structure(Array(17000).fill(null)), 'nodes');
  assert.equal(structure(Array.from({ length: 50 }).reduce(o => ({ o }), {})), 'depth');
});

test('IP scores expire, observation cannot consume an enforcement budget', async () => {
  let t = 0;
  const o = guard(() => t);
  const addr = '192.0.2.7';
  for (let i = 0; i < 20; i++) o.failed(addr, 'route', false);
  assert.equal(o.failed(addr, 'route', true), false);
  for (let i = 0; i < 6; i++) assert.equal(o.failed(addr, 'protocol', true), false);
  assert.equal(o.failed(addr, 'route', true), true);
  assert.equal(o.failed('invalid', 'route', true), false);
  assert.equal(o.failed('2001:db8::1', 'route', true), false);
  t += 600001;
  assert.equal(o.failed(addr, 'route', true), false);
  const row = o.drain();
  assert.deepEqual(row, { 'ip.route': 24, 'ip.hot': 2, 'ip.protocol': 6 });
});

test('distinct outside ids accumulate even in small batches; ordinary repeats and other accounts pass', () => {
  let t = 0;
  const o = guard(() => t);
  for (const mode of [false, true]) {
    for (let i = 0; i < 120; i++) assert.equal(o.bulk(1, ['pid' + i], mode), false);
    assert.equal(o.bulk(1, ['pid0', 'pid1'], mode), false);
    assert.equal(o.bulk(1, ['pid121'], mode), mode);
  }
  assert.equal(o.bulk(2, ['pid121'], true), false);
  t += 60000;
  assert.equal(o.bulk(1, ['pid121'], true), false);
  assert.deepEqual(o.drain(), { 'bulk.changed': 242, 'bulk.over': 2, 'bulk.refused': 1 });
});

test('metric keys are restricted to known categories', () => {
  const observer = guard();
  assert.throws(() => observer.inspect('private data'), TypeError);
  assert.throws(() => observer.failed('192.0.2.2', 'private data'), TypeError);
  assert.deepEqual(observer.drain(), {});
});
