'use strict';

const { isIP } = require('node:net');
const { createLogger, startTrace, currentTraceId, isCollectorUrl } = require('./index');

/** The caller's address. Behind a proxy `req.ip` is the proxy, so read its headers first. */
function clientIp(req) {
  const headers = req.headers || {};
  for (const name of ['cf-connecting-ip', 'true-client-ip', 'x-forwarded-for']) {
    const first = String(headers[name] || '').split(',')[0].trim();
    const address = first.replace(/^\[([^\]]+)\](:\d+)?$/, '$1').replace(/^(\d+(?:\.\d+){3}):\d+$/, '$1');
    if (isIP(address)) return address.replace(/^::ffff:(?=\d+\.)/i, '');
  }
  return req.ip ? String(req.ip).replace(/^::ffff:(?=\d+\.)/i, '') : undefined;
}

function blackbox(opts) {
  const log = createLogger(opts);
  const collectorUrl = (opts && opts.collectorUrl) || 'http://127.0.0.1:4319';
  return function blackboxMiddleware(req, res, next) {
    const path = req.path || req.url || '';
    if (isCollectorUrl(path, collectorUrl) || isCollectorUrl(req.originalUrl || '', collectorUrl)) {
      return next();
    }
    const traceId = startTrace(req.headers.traceparent);
    req.blackboxTraceId = traceId;
    res.setHeader('X-Request-Id', req.headers['x-request-id'] || traceId);
    res.setHeader('traceparent', '00-' + traceId + '-0000000000000000-01');
    const started = Date.now();
    const chunks = [];
    const originalWrite = res.write;
    const originalEnd = res.end;
    res.write = function (chunk, enc, cb) {
      if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, enc));
      return originalWrite.call(this, chunk, enc, cb);
    };
    res.end = function (chunk, enc, cb) {
      if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, enc));
      return originalEnd.call(this, chunk, enc, cb);
    };
    res.on('finish', () => {
      log.information('HTTP ' + req.method + ' ' + path, {
        EventCategory: res.statusCode >= 500 ? 'exception' : 'api_request',
        TraceId: currentTraceId(),
        RequestMethod: req.method,
        RequestPath: path,
        Path: path,
        Method: req.method,
        StatusCode: res.statusCode,
        DurationMs: Date.now() - started,
        RequestBody: typeof req.body === 'string' ? req.body : req.body ? JSON.stringify(req.body) : undefined,
        ResponseBody: Buffer.concat(chunks).toString('utf8'),
        ClientIp: clientIp(req),
        ForwardedFor: req.headers['x-forwarded-for'],
      });
    });
    next();
  };
}

module.exports = { blackbox, clientIp };
