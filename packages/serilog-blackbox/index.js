'use strict';

const { describeError } = require('./describe-error');

const DEFAULT_URL = '/blackbox';

let activeTraceId = newTraceId();

function newTraceId() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** The trace id in a traceparent header, or undefined. */
function parseTraceparent(traceparent) {
  const id = String(traceparent || '').split('-')[1];
  return /^[0-9a-f]{32}$/i.test(id) ? id.toLowerCase() : undefined;
}

/** True for the logger's own calls, which must not be logged. */
function isBlackboxUrl(url) {
  return String(url || '').split('?')[0].endsWith('/v1/events');
}

function currentTraceId() {
  return activeTraceId;
}

function startTrace(traceparent) {
  activeTraceId = parseTraceparent(traceparent) || newTraceId();
  return activeTraceId;
}

/** A logger that posts to `{url}/v1/events`. An empty url turns it off. */
function createLogger(options) {
  const url = (options.url ?? DEFAULT_URL).replace(/\/$/, '');

  function emit(level, message, properties, error) {
    if (options.url === '') return;
    const event = {
      '@t': new Date().toISOString(),
      '@l': level,
      '@m': message,
      Application: options.application,
      TraceId: activeTraceId,
      EventCategory: error === undefined ? 'application' : 'exception',
      ...properties,
    };
    if (error !== undefined) event['@x'] = describeError(error);
    if (isBlackboxUrl(event.Path || event.RequestPath || event.Url)) return;

    const failed = (err) => console.error('Blackbox event not sent:', err && err.message ? err.message : err);
    try {
      fetch(url + '/v1/events', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ events: [event] }),
        keepalive: true,
      }).catch(failed);
    } catch (err) {
      failed(err);
    }
  }

  return {
    debug: (message, properties) => emit('Debug', message, properties),
    information: (message, properties) => emit('Information', message, properties),
    warning: (message, properties) => emit('Warning', message, properties),
    error: (error, message, properties) => emit('Error', message, properties, error === undefined ? 'undefined' : error),
  };
}

module.exports = { createLogger, currentTraceId, startTrace, newTraceId, parseTraceparent, isBlackboxUrl, describeError };
