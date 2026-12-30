'use strict';

const { createLogger, startTrace, currentTraceId, isCollectorUrl } = require('./index');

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
        ClientIp: req.ip,
      });
    });
    next();
  };
}

module.exports = { blackbox };
