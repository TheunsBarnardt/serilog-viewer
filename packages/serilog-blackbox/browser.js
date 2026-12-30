'use strict';

const core = require('./index');

function installBrowser(opts) {
  const log = core.createLogger(opts);
  const collectorUrl = (opts && opts.collectorUrl) || 'http://127.0.0.1:4319';
  if (typeof window === 'undefined') return log;

  window.addEventListener('error', (event) => {
    log.error(event.error || event.message, 'UI error', { EventCategory: 'exception' });
  });
  window.addEventListener('unhandledrejection', (event) => {
    log.error(event.reason, 'UI unhandled rejection', { EventCategory: 'exception' });
  });

  const originalFetch = window.fetch.bind(window);
  window.fetch = function (input, init) {
    const url = typeof input === 'string' ? input : input && input.url;
    if (core.isCollectorUrl(url, collectorUrl)) {
      return originalFetch(input, init);
    }
    const headers = new Headers((init && init.headers) || (input && input.headers) || {});
    const traceId = core.currentTraceId();
    if (!headers.has('traceparent')) headers.set('traceparent', '00-' + traceId + '-0000000000000000-01');
    if (!headers.has('X-Request-Id')) headers.set('X-Request-Id', traceId);
    const nextInit = Object.assign({}, init, { headers });
    const started = Date.now();
    return originalFetch(input, nextInit).then(
      (response) => {
        log.information('HTTP ' + ((init && init.method) || 'GET') + ' ' + url, {
          EventCategory: 'api_request',
          TraceId: traceId,
          Url: url,
          StatusCode: response.status,
          DurationMs: Date.now() - started,
        });
        return response;
      },
      (error) => {
        log.error(error, 'HTTP request failed', { EventCategory: 'exception', Url: url, TraceId: traceId });
        throw error;
      }
    );
  };

  return log;
}

module.exports = { installBrowser, createLogger: core.createLogger, startTrace: core.startTrace, currentTraceId: core.currentTraceId };
