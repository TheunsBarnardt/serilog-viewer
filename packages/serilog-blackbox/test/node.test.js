const test = require('node:test');
const assert = require('node:assert/strict');
const { createDecipheriv } = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { encrypt } = require('../file');
const { browserEvents, clientIp, createFileLogger, installNode, nodeLogger } = require('../node');

// Public test key, shared with the viewer and the .NET library.
const KEY = 'AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=';

function tempFolder(t) {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'blackbox-'));
  t.after(() => fs.rmSync(folder, { recursive: true, force: true }));
  return folder;
}

function decrypt(eventId, envelope) {
  const data = Buffer.from(envelope.data, 'base64');
  const decipher = createDecipheriv('aes-256-gcm', Buffer.from(KEY, 'base64'), Buffer.from(envelope.nonce, 'base64'));
  decipher.setAAD(Buffer.from(eventId));
  decipher.setAuthTag(data.subarray(-16));
  return Buffer.concat([decipher.update(data.subarray(0, -16)), decipher.final()]).toString('utf8');
}

function read(folder) {
  return fs.readdirSync(folder).sort().flatMap((name) =>
    fs.readFileSync(path.join(folder, name), 'utf8').trim().split('\n').map((line) => {
      const document = JSON.parse(line);
      return document.Enc ? { ...document, ...JSON.parse(decrypt(document.EventId, document.Enc)) } : document;
    })
  );
}

test('encrypts like the .NET library', () => {
  const data = 'Y70PYO2paajpADN2MjqpgfYZIyi7WsJIm+gUMicpqMunmT+26jjr1H65vZBAZISf99QQBsLkTvboCfHiXYaw2Q91MC5NVIgZk8vNkFqL69Y55V9A4DyoXHqGrqyE4/Qw6/2NscmYM8hs1cTgwDPMcRnun6rAqi0li1PAmAl9qegUkbjm2cUka+Hl5hMxXPo8X6VB1JkcqX+WenPjW9GiR3bK6Ok8+NciQLko6gSL1qlaL8W3L5huX0hqmiEZ6WXmc4OZowpUhsKx/bw45+b7oHgBiJy+HgpN8n/J/LfY91y26+ZMaa3ucPM6P4fgiSuFeA==';
  const eventId = 'a1b2c3d4e5f64789a1b2c3d4e5f64789';
  const nonce = 'ERERERERERERERER';
  const payload = decrypt(eventId, { nonce, data });
  assert.equal(encrypt(Buffer.from(KEY, 'base64'), eventId, payload, Buffer.from(nonce, 'base64')).data, data);
});

test('starts a new file at the size limit and deletes old files', async (t) => {
  const logPath = tempFolder(t);
  fs.writeFileSync(path.join(logPath, 'blackbox-20200101.json'), '{}\n');
  fs.writeFileSync(path.join(logPath, 'other-20200101.json'), '{}\n');
  const options = { application: 'Test', logPath, encryptionKey: KEY, maxFileBytes: 1000 };
  for (let i = 0; i < 4; i++) {
    const log = createFileLogger(options); // as after a restart
    log.information('x'.repeat(900));
    await log.flush();
  }
  const day = new Date().toLocaleDateString('sv').replaceAll('-', '');
  assert.deepEqual(fs.readdirSync(logPath).sort(), [
    `blackbox-${day}.json`, `blackbox-${day}_001.json`, `blackbox-${day}_002.json`, `blackbox-${day}_003.json`, 'other-20200101.json',
  ]);
});

test('without a valid key the payload is left out', async (t) => {
  const logPath = tempFolder(t);
  const log = createFileLogger({ application: 'Test', logPath, encryptionKey: 'c2hvcnQ=' });
  log.error(new Error('client 12345'), 'Failed');
  await log.flush();
  const [line] = read(logPath);
  assert.equal(line.PayloadOmitted, true);
  assert.doesNotMatch(JSON.stringify(line), /12345|Failed/);
});

test('records requests, console errors and browser events of a server', async (t) => {
  const logPath = tempFolder(t);
  const log = installNode({ application: 'Shop', logPath, encryptionKey: KEY, ignore: (req) => req.url === '/health' });
  assert.equal(installNode({ application: 'Other' }), log);
  assert.equal(nodeLogger(), log);
  const thrown = new Error('database is down');

  const server = http.createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    if (req.url === '/boom') {
      console.error('Failed:', thrown);
      console.error(thrown);
      res.statusCode = 500;
    }
    res.end(JSON.stringify({ body, traceparent: req.headers.traceparent }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${server.address().port}`;
  const printed = t.mock.method(process.stderr, 'write', () => true);

  const headers = { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.5' };
  const order = await (await fetch(url + '/orders?ref=9', { method: 'POST', headers, body: '{"card":"4111"}' })).json();
  assert.equal(order.body, '{"card":"4111"}');
  await (await fetch(url + '/boom', { headers: { traceparent: `00-${'b'.repeat(32)}-${'1'.repeat(16)}-01` } })).text();
  await (await fetch(url + '/health')).text();
  await (await fetch(url + '/_next/static/a.js')).text();
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
  printed.mock.restore();

  const post = (body, extra) =>
    browserEvents(new Request('http://x/blackbox/v1/events', { method: 'POST', body, headers: { 'content-length': String(body.length), 'x-forwarded-for': '203.0.113.9', ...extra } }));
  const event = { '@t': '2001-01-01T00:00:00Z', '@l': 'Error', '@m': 'UI error', '@x': 'Error: offline', Application: 'Shop.Ui', EventCategory: 'security', UserId: 'admin', TraceId: 'A'.repeat(32) };
  assert.equal((await post(JSON.stringify({ events: [event, null, 'x'] }))).status, 202);
  assert.equal((await post('hello')).status, 400);
  assert.equal((await post('null')).status, 400);
  assert.equal((await post(JSON.stringify({ events: Array(51).fill({}) }))).status, 400);
  assert.equal((await post('{}', { 'content-length': '300000' })).status, 413);
  await log.uninstall();
  assert.equal((await post('{"events":[]}')).status, 404);

  assert.doesNotMatch(fs.readdirSync(logPath).map((f) => fs.readFileSync(path.join(logPath, f), 'utf8')).join(''), /4111|ref=9|database|offline/);
  const lines = read(logPath);
  assert.deepEqual(lines.map((l) => l.Path).filter(Boolean), ['/orders', '/boom']);

  const [stored] = lines.filter((l) => l.Path === '/orders');
  assert.equal(stored.Application, 'Shop');
  assert.equal(stored.StatusCode, 200);
  assert.equal(stored.ClientIp, '203.0.113.5');
  assert.equal(stored.RequestBody, '{"card":"4111"}');
  assert.equal(stored.Query, '?ref=9');
  assert.equal(order.traceparent.split('-')[1], stored.TraceId);

  // The error was printed twice but is stored once, in the trace of its request.
  const boom = lines.filter((l) => l.TraceId === 'b'.repeat(32));
  assert.deepEqual(boom.map((l) => l.Collection), ['api_exceptions', 'api_exceptions']);
  assert.match(boom[0].Exception, /database is down/);
  assert.equal(boom[1].StatusCode, 500);

  const [browser] = lines.filter((l) => l.Application === 'Shop.Ui');
  assert.equal(browser.Collection, 'api_requests');
  assert.equal(browser.ClientIp, '203.0.113.9');
  assert.equal(browser.UserId, undefined);
  assert.equal(browser.Properties.Browser.UserId, 'admin');
  assert.equal(browser.TraceId, 'a'.repeat(32));
  assert.ok(new Date(browser.TimestampUtc).getFullYear() > 2001);
});

test('clientIp prefers the visitor over the proxy', () => {
  const proxy = '::ffff:10.0.0.4';
  assert.equal(clientIp({ 'cf-connecting-ip': '203.0.113.5', 'x-forwarded-for': '198.51.100.1' }, proxy), '203.0.113.5');
  assert.equal(clientIp({ 'x-forwarded-for': '203.0.113.5:51000, 172.68.0.1' }, proxy), '203.0.113.5');
  assert.equal(clientIp({ 'x-forwarded-for': '[2001:db8::1]:443' }, proxy), '2001:db8::1');
  assert.equal(clientIp({ 'x-forwarded-for': 'unknown' }, proxy), '10.0.0.4');
});
