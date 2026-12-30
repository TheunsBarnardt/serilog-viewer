'use strict';

const core = require('./index');

/**
 * Log errors nobody caught, and with `captureFetch` also every fetch call. Leave that off when the app already logs its
 * calls, for example in an Angular interceptor.
 */
function installBrowser(options) {
  const log = core.createLogger(options);
  if (typeof window === 'undefined') return log;

  window.addEventListener('error', (event) => {
    log.error(event.error || event.message, 'UI error');
  });
  window.addEventListener('unhandledrejection', (event) => {
    log.error(event.reason, 'UI unhandled rejection');
  });
  if (options.captureFetch) captureFetch(log, options.url);
  return log;
}

function captureFetch(log, blackboxUrl) {
  // Other sites refuse calls with headers they do not know, so only our own servers get the trace.
  const own = [location.origin, new URL(blackboxUrl || '/', location.href).origin];
  const originalFetch = window.fetch.bind(window);
  window.fetch = async (input, init) => {
    const request = new Request(input, init);
    if (core.isBlackboxUrl(request.url)) return originalFetch(input, init);

    const traceId = core.parseTraceparent(request.headers.get('traceparent')) || core.newTraceId();
    if (own.includes(new URL(request.url).origin)) {
      request.headers.set('traceparent', '00-' + traceId + '-' + core.newTraceId().slice(0, 16) + '-01');
    }
    const started = Date.now();
    const message = 'HTTP ' + request.method + ' ' + new URL(request.url).pathname;
    const properties = { TraceId: traceId, Method: request.method, Url: request.url };
    try {
      const response = await originalFetch(request);
      log.information(message, { ...properties, EventCategory: 'api_request', StatusCode: response.status, DurationMs: Date.now() - started });
      return response;
    } catch (error) {
      if (error?.name !== 'AbortError') log.error(error, message, properties);
      throw error;
    }
  };
}

module.exports = { installBrowser };
