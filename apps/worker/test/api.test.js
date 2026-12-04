// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { setup, envelope, b64, BASE } from './helpers.js';

test('state: create, get, stale 409, missing 428', async () => {
  const s = setup();
  assert.equal((await s.call('GET', '/v1/state')).status, 404);
  assert.equal((await s.call('PUT', '/v1/state', { body: envelope() })).status, 428);
  let r = await s.call('PUT', '/v1/state', { body: envelope(), headers: { 'if-match': '"0"' } });
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('etag'), '"1"');
  r = await s.call('GET', '/v1/state');
  assert.equal(r.headers.get('etag'), '"1"');
  assert.deepEqual(await r.json(), envelope());
  r = await s.call('PUT', '/v1/state', { body: envelope('b3RoZXI'), headers: { 'if-match': '"1"' } });
  assert.equal(r.headers.get('etag'), '"2"');
  r = await s.call('PUT', '/v1/state', { body: envelope('c3RhbGU'), headers: { 'if-match': '"1"' } });
  assert.equal(r.status, 409);
  const body = await r.json();
  assert.equal(body.rev, 2);
  assert.ok(!JSON.stringify(body).includes('b3RoZXI'));
  r = await s.call('PUT', '/v1/state', { body: envelope(), headers: { 'if-match': 'garbage!' } });
  assert.equal(r.status, 400);
});

test('state: concurrent writers, exactly one wins', async () => {
  const s = setup();
  await s.call('PUT', '/v1/state', { body: envelope(), headers: { 'if-match': '0' } });
  const rs = await Promise.all([1, 2, 3, 4].map(() => s.call('PUT', '/v1/state', { body: envelope(), headers: { 'if-match': '1' } })));
  assert.equal(rs.filter((r) => r.status === 200).length, 1);
  assert.equal(rs.filter((r) => r.status === 409).length, 3);
});

test('envelope shape validation -> 422', async () => {
  const s = setup();
  const bad = [
    {}, [], 'str', null, { v: 1, alg: 'A256GCM', iv: b64(16) },
    { ...envelope(), extra: 1 }, { ...envelope(), v: '1' }, { ...envelope(), iv: 'not base64!!' },
    { ...envelope(), ct: '' }, { ...envelope(), ct: 'a+b/c=' }, { ...envelope(), alg: 'x y' },
  ];
  for (const b of bad) {
    const r = await s.call('PUT', '/v1/state', { body: JSON.stringify(b), headers: { 'if-match': '0' } });
    assert.equal(r.status, 422, JSON.stringify(b));
  }
  assert.equal((await s.call('PUT', '/v1/state', { body: '{not json', headers: { 'if-match': '0' } })).status, 422);
});

test('size limits -> 413 (header and streamed)', async () => {
  const s = setup({}, { MAX_STATE_BYTES: '200', MAX_FILE_BYTES: '100' });
  const big = envelope(b64(500));
  assert.equal((await s.call('PUT', '/v1/state', { body: big, headers: { 'if-match': '0' } })).status, 413);
  assert.equal((await s.call('PUT', '/v1/files/' + b64(20), { body: new Uint8Array(101) })).status, 413);
  assert.equal((await s.call('PUT', '/v1/files/' + b64(20), { body: new Uint8Array(100) })).status, 200);
  // lying content-length
  const r = await s.handle(new Request(BASE + '/v1/files/' + b64(20), {
    method: 'PUT', headers: { authorization: `Bearer ${await s.token()}`, 'content-length': '5' }, body: new Uint8Array(0),
  }), s.env);
  assert.ok([200, 422].includes(r.status));
  const r2 = await s.call('PUT', '/v1/files/' + b64(20), { body: new Uint8Array(10), headers: { 'content-length': '99999' } });
  assert.equal(r2.status, 413);
});

test('history capped and metadata only', async () => {
  const s = setup({}, { HISTORY_LIMIT: '3' });
  for (let i = 0; i < 6; i++) {
    const r = await s.call('PUT', '/v1/state', { body: envelope(), headers: { 'if-match': String(i) } });
    assert.equal(r.status, 200);
    s.clock.t += 1000;
  }
  const r = await s.call('GET', '/v1/history');
  const { revisions } = await r.json();
  assert.deepEqual(revisions.map((x) => x.rev), [6, 5, 4]);
  for (const x of revisions) assert.deepEqual(Object.keys(x).sort(), ['at', 'rev', 'size']);
  assert.ok(!JSON.stringify(revisions).includes('Y2lwaGVy'));
});

test('files: roundtrip opaque bytes, delete, no rendering headers', async () => {
  const s = setup();
  const id = 'AbCd_-0123456789xyz';
  const data = new Uint8Array([0, 1, 2, 255, 60, 115, 99]); // includes "<sc"
  assert.equal((await s.call('PUT', `/v1/files/${id}`, { body: data })).status, 200);
  const r = await s.call('GET', `/v1/files/${id}`);
  assert.equal(r.headers.get('content-type'), 'application/octet-stream');
  assert.equal(r.headers.get('content-disposition'), 'attachment');
  assert.deepEqual(new Uint8Array(await r.arrayBuffer()), data);
  assert.equal((await s.call('DELETE', `/v1/files/${id}`)).status, 204);
  assert.equal((await s.call('GET', `/v1/files/${id}`)).status, 404);
  assert.equal((await s.call('DELETE', `/v1/files/${id}`)).status, 404);
});

test('file id traversal and encoded variants are rejected', async () => {
  const s = setup();
  await s.call('PUT', '/v1/state', { body: envelope(), headers: { 'if-match': '0' } });
  const ids = [
    '..', '%2e%2e', '%2e%2e%2f%2e%2e', '..%2fstate', '%2e%2e%5cstate', 'a%2fb', '%252e%252e', 'state',
    'short', 'x'.repeat(65), 'abc%00def0123456789', 'abc.def0123456789xyz', '%u002e%u002e', 'a'.repeat(16) + '%2f',
    '..%c0%afstate' + 'a'.repeat(10), '\\..\\x',
  ];
  for (const id of ids) {
    for (const m of ['GET', 'PUT', 'DELETE']) {
      const r = await s.call(m, `/v1/files/${id}`, { body: m === 'PUT' ? new Uint8Array(4) : undefined });
      assert.ok([400, 404].includes(r.status), `${m} ${id} -> ${r.status}`);
    }
  }
  // slash inside segment never matches a file route; normalised dot segments hit other routes, not files
  assert.equal((await s.call('GET', '/v1/files/a/b')).status, 404);
  const r = await s.call('GET', '/v1/files/../state');
  assert.equal(new URL(r.url || BASE).pathname === '/v1/files/../state', false);
  assert.ok(r.headers.get('content-type').startsWith('application/json'));
  // nothing stored outside files/
  assert.equal((await s.storage.list('files/')).length, 0);
});

test('devices: register, list, revoke invalidates tokens', async () => {
  const s = setup();
  const id = 'laptop-0001';
  const rec = { label: 'Laptop', wrapped: b64(60) };
  assert.equal((await s.call('PUT', `/v1/devices/${id}`, { body: rec })).status, 200);
  assert.equal((await s.call('PUT', `/v1/devices/${id}`, { body: { label: 'x', wrapped: 'bad!' } })).status, 422);
  assert.equal((await s.call('PUT', `/v1/devices/${id}`, { body: { ...rec, extra: 1 } })).status, 422);
  const l = await (await s.call('GET', '/v1/devices')).json();
  assert.equal(l.devices.length, 1);
  assert.equal(l.devices[0].wrapped, rec.wrapped);
  const tok = await s.token(id, 'rw');
  assert.equal((await s.call('GET', '/v1/devices', { tok })).status, 200);
  assert.equal((await s.call('DELETE', `/v1/devices/${id}`)).status, 200);
  assert.equal((await s.call('GET', '/v1/devices', { tok })).status, 401);
  assert.equal((await s.call('PUT', `/v1/devices/${id}`, { body: rec })).status, 409);
  assert.equal((await (await s.call('GET', '/v1/devices')).json()).devices.length, 0);
  assert.equal((await s.call('PUT', '/v1/devices/a%2fb', { body: rec })).status, 400);
});

test('scopes enforced', async () => {
  const s = setup();
  const ro = await s.token('device-ro01', 'ro');
  const rw = await s.token('device-rw01', 'rw');
  assert.equal((await s.call('PUT', '/v1/state', { body: envelope(), headers: { 'if-match': '0' }, tok: ro })).status, 403);
  assert.equal((await s.call('PUT', '/v1/state', { body: envelope(), headers: { 'if-match': '0' }, tok: rw })).status, 200);
  assert.equal((await s.call('GET', '/v1/state', { tok: ro })).status, 200);
  assert.equal((await s.call('PUT', '/v1/devices/dev-12345', { body: { label: 'a', wrapped: 'AAAA' }, tok: rw })).status, 403);
});

test('method not allowed and unknown routes', async () => {
  const s = setup();
  let r = await s.call('POST', '/v1/state', { body: '{}' });
  assert.equal(r.status, 405);
  assert.equal(r.headers.get('allow'), 'GET, PUT');
  assert.equal((await s.call('DELETE', '/v1/state')).status, 405);
  assert.equal((await s.call('PUT', '/v1/history', { body: '{}' })).status, 405);
  assert.equal((await s.call('GET', '/v1/devices/dev-12345')).status, 405);
  assert.equal((await s.call('GET', '/v2/state')).status, 404);
  assert.equal((await s.call('GET', '/')).status, 404);
});
