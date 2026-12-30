const test = require('node:test');
const assert = require('node:assert/strict');
const { createLogger, isCollectorUrl, startTrace } = require('../index');

test('collector urls are skipped', () => {
  assert.equal(isCollectorUrl('http://127.0.0.1:4319/v1/events'), true);
  assert.equal(isCollectorUrl('/Auth/Account/Login'), false);
});

test('startTrace keeps a 32-char id from traceparent', () => {
  const id = startTrace('00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01');
  assert.equal(id, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
});

test('createLogger returns serilog-style methods', () => {
  const log = createLogger({ application: 'Test.Ui', collectorUrl: 'http://127.0.0.1:9' });
  assert.equal(typeof log.information, 'function');
  assert.equal(typeof log.error, 'function');
});
