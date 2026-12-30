const test = require('node:test');
const assert = require('node:assert/strict');
const { createLogger, describeError, isBlackboxUrl, startTrace } = require('../index');
const { clientIp } = require('../express');

test('an Angular HttpErrorResponse keeps its message and server answer', () => {
  const text = describeError({
    name: 'HttpErrorResponse',
    message: 'Http failure response for /Auth/Account/Login: 500 Server Error',
    status: 500,
    error: { errorCode: 'Db_Error', errorMessage: 'Invalid column name' },
  });
  assert.match(text, /^HttpErrorResponse: Http failure response for \/Auth\/Account\/Login: 500/);
  assert.match(text, /Response: .*Invalid column name/);
});

test('no thrown value is logged as [object Object]', () => {
  const circular = { code: 'E1' };
  circular.self = circular;
  for (const value of [{}, { code: 7 }, circular, [{}], Object.create(null), 'plain', null, undefined]) {
    assert.doesNotMatch(describeError(value), /\[object/);
  }
  assert.match(describeError(circular), /E1/);
  assert.match(describeError(new Error('outer', { cause: new Error('inner') })), /outer[\s\S]*Caused by: Error: inner/);
});

test('the logger posts the described error', async () => {
  const original = globalThis.fetch;
  let sent;
  let target;
  globalThis.fetch = (url, init) => {
    target = url;
    sent = JSON.parse(init.body).events[0];
    return Promise.resolve();
  };
  try {
    createLogger({ application: 'Test.Ui' }).error({ message: 'offline' }, 'HTTP GET /x');
  } finally {
    globalThis.fetch = original;
  }
  assert.equal(target, '/blackbox/v1/events');
  assert.equal(sent['@x'], 'Error: offline');
  assert.equal(sent.Exception, 'Error: offline');
});

test('clientIp prefers the visitor over the proxy', () => {
  const ip = '10.0.0.4';
  assert.equal(clientIp({ headers: { 'cf-connecting-ip': '203.0.113.5', 'x-forwarded-for': '198.51.100.1' }, ip }), '203.0.113.5');
  assert.equal(clientIp({ headers: { 'x-forwarded-for': '203.0.113.5:51000, 172.68.0.1' }, ip }), '203.0.113.5');
  assert.equal(clientIp({ headers: { 'x-forwarded-for': '[2001:db8::1]:443' }, ip }), '2001:db8::1');
  assert.equal(clientIp({ headers: { 'x-forwarded-for': 'unknown' }, ip: '::ffff:10.0.0.4' }), '10.0.0.4');
});

test('the logger does not log its own calls', () => {
  assert.equal(isBlackboxUrl('https://api.example/blackbox/v1/events'), true);
  assert.equal(isBlackboxUrl('/Auth/Account/Login'), false);
});

test('startTrace keeps a 32-char id from traceparent', () => {
  const id = startTrace('00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01');
  assert.equal(id, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
});

test('createLogger returns serilog-style methods', () => {
  const log = createLogger({ application: 'Test.Ui', url: 'http://127.0.0.1:9' });
  assert.equal(typeof log.information, 'function');
  assert.equal(typeof log.error, 'function');
});
