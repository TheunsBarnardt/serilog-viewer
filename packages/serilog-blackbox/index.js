'use strict';

const { describeError } = require('./describe-error');

const DEFAULT_URL = 'http://127.0.0.1:4319';

let activeTraceId = randomTraceId();
let options = { application: 'app', collectorUrl: DEFAULT_URL };

function randomTraceId() {
  const bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function isCollectorUrl(url, collectorUrl) {
  const target = String(url || '');
  const collector = String(collectorUrl || options.collectorUrl || DEFAULT_URL).replace(/\/$/, '');
  return (
    target.startsWith(collector) ||
    target.includes('/v1/events') ||
    target.includes('/v1/clef')
  );
}

function currentTraceId() {
  return activeTraceId;
}

function startTrace(traceparent) {
  if (traceparent) {
    const parts = String(traceparent).split('-');
    if (parts.length >= 2 && parts[1].length === 32) {
      activeTraceId = parts[1];
      return activeTraceId;
    }
  }
  activeTraceId = randomTraceId();
  return activeTraceId;
}

function emit(level, message, properties, error) {
  const collectorUrl = options.collectorUrl || DEFAULT_URL;
  const event = Object.assign(
    {
      '@t': new Date().toISOString(),
      '@l': level,
      '@mt': message,
      '@m': message,
      Application: options.application,
      TraceId: (properties && properties.TraceId) || activeTraceId,
      EventCategory: error ? 'exception' : (properties && properties.EventCategory) || 'application',
    },
    properties || {}
  );
  if (error) {
    event['@x'] = describeError(error);
    event.Exception = event['@x'];
  }
  if (isCollectorUrl(event.Path || event.RequestPath || event.Url || '', collectorUrl)) {
    return;
  }
  const headers = { 'Content-Type': 'application/json' };
  if (options.writeToken) headers.Authorization = 'Bearer ' + options.writeToken;
  const body = JSON.stringify({ events: [event] });
  try {
    if (typeof fetch === 'function') {
      fetch(collectorUrl.replace(/\/$/, '') + '/v1/events', {
        method: 'POST',
        headers,
        body,
        keepalive: true,
      }).catch((err) => console.error('Blackbox collector unavailable:', err && err.message ? err.message : err));
    }
  } catch (err) {
    console.error('Blackbox collector unavailable:', err && err.message ? err.message : err);
  }
}

function createLogger(opts) {
  options = Object.assign({ collectorUrl: DEFAULT_URL }, opts || {});
  const api = {
    debug(message, properties) {
      emit('Debug', message, properties);
    },
    information(message, properties) {
      emit('Information', message, properties);
    },
    warning(message, properties) {
      emit('Warning', message, properties);
    },
    error(error, message, properties) {
      emit('Error', message, properties, error);
    },
    forTrace(traceId) {
      activeTraceId = traceId;
      return api;
    },
  };
  return api;
}

module.exports = {
  createLogger,
  currentTraceId,
  startTrace,
  isCollectorUrl,
  describeError,
};
