'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const http = require('node:http');
const { isIP } = require('node:net');
const { format } = require('node:util');
const { describeError, isBlackboxUrl, newTraceId, parseTraceparent } = require('./index');
const { BlackboxFile } = require('./file');

// Bundlers such as Next.js load this module more than once in one process. All copies share one file.
const INSTALLED = Symbol.for('serilog-blackbox');

const MAX_EVENT_BYTES = 256 * 1024;
const MAX_EVENTS = 50;
const STATIC = /^\/_next\/|\.(?:css|js|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|mp4)$/i;
const TEXT = /json|text|xml|x-www-form-urlencoded/i;

/** The caller's address. Behind a proxy the connection is the proxy, so its headers come first. For logging only: a caller can fake them. */
function clientIp(headers, connection) {
  for (const name of ['cf-connecting-ip', 'true-client-ip', 'x-forwarded-for']) {
    const first = String(headers[name] || '').split(',')[0].trim();
    const address = first.replace(/^\[([^\]]+)\](:\d+)?$/, '$1').replace(/^(\d+(?:\.\d+){3}):\d+$/, '$1');
    if (isIP(address)) return withoutMapping(address);
  }
  return connection ? withoutMapping(connection) : undefined;
}

function withoutMapping(address) {
  return address.replace(/^::ffff:(?=\d+\.)/i, '');
}

function createFileLogger(options) {
  const file = new BlackboxFile(options);
  const trace = new AsyncLocalStorage();
  const seen = new WeakSet(); // an error is often both thrown and passed to console.error

  const write = (Severity, Message, properties, error) => {
    if (error && typeof error === 'object') {
      if (seen.has(error)) return;
      seen.add(error);
    }
    const event = { TraceId: trace.getStore(), ...properties, Severity, Message };
    if (error !== undefined) event.Exception = describeError(error);
    file.write(event);
  };
  return {
    debug: (message, properties) => write('Debug', message, properties),
    information: (message, properties) => write('Information', message, properties),
    warning: (message, properties) => write('Warning', message, properties),
    error: (error, message, properties) => write('Error', message, properties, error),
    flush: () => file.flush(),
    file,
    trace,
  };
}

/** Record every request to every HTTP server in this process. */
function captureRequests(log, { ignore, maxBodyBytes = 1024 * 1024 }) {
  const emit = http.Server.prototype.emit;
  http.Server.prototype.emit = function (type, req, res) {
    if (type !== 'request') return emit.apply(this, arguments);

    const [path, query] = req.url.split(/\?(.*)/s);
    if (isBlackboxUrl(path)) return emit.apply(this, arguments);

    const started = performance.now();
    const traceId = parseTraceparent(req.headers.traceparent) || newTraceId();
    // The app can pass this header on, so the next app logs the same trace.
    req.headers.traceparent ||= '00-' + traceId + '-' + newTraceId().slice(0, 16) + '-01';
    const body = readBody(req, maxBodyBytes);
    const quiet = STATIC.test(path) || (ignore && ignore(req));

    res.once('close', () => {
      const failed = res.statusCode >= 500;
      if (quiet && !failed) return;
      log.file.write({
        Severity: failed ? 'Error' : 'Information',
        Message: req.method + ' ' + path + ' ' + res.statusCode,
        EventCategory: failed ? 'exception' : 'api_request',
        TraceId: traceId,
        ClientIp: clientIp(req.headers, req.socket.remoteAddress),
        ForwardedFor: req.headers['x-forwarded-for'],
        UserAgent: req.headers['user-agent'],
        Host: req.headers.host,
        Method: req.method,
        Path: path,
        Query: query ? '?' + query : undefined,
        StatusCode: res.statusCode,
        DurationMs: Math.round((performance.now() - started) * 100) / 100,
        Success: !failed,
        RequestBody: body(),
        Aborted: res.writableFinished ? undefined : true,
      });
    });
    return log.trace.run(traceId, () => emit.apply(this, arguments));
  };
  return () => (http.Server.prototype.emit = emit);
}

/** Looks along while the app reads the body, so the app still gets all of it. */
function readBody(req, limit) {
  if (!TEXT.test(req.headers['content-type'] || '')) return () => undefined;
  let chunks = [];
  let size = 0;
  const emit = req.emit;
  req.emit = function (type, chunk) {
    if (type === 'data' && chunks) {
      const bytes = Buffer.from(chunk);
      size += bytes.length;
      if (size > limit) chunks = null;
      else chunks.push(bytes);
    }
    return emit.apply(this, arguments);
  };
  return () => (chunks && size ? Buffer.concat(chunks).toString('utf8') : undefined);
}

/** Also record console.warn and console.error. They still print. */
function captureConsole(log) {
  const { warn, error } = console;
  let busy = false;
  const capture = (original, record) =>
    function (...args) {
      if (!busy) {
        busy = true;
        try {
          record(args);
        } finally {
          busy = false;
        }
      }
      return original.apply(this, args);
    };
  console.warn = capture(warn, (args) => log.warning(format(...args)));
  console.error = capture(error, (args) => {
    const thrown = args.find((arg) => arg instanceof Error);
    log.error(thrown, format(...args), { EventCategory: 'exception' });
  });
  return () => Object.assign(console, { warn, error });
}

/**
 * Write requests, errors and console warnings of this process to daily Blackbox files. Call it once, at the start.
 * Settings come from Blackbox__LogPath and Blackbox__Encryption__Key.
 */
function installNode(options) {
  if (globalThis[INSTALLED]) return globalThis[INSTALLED];
  const log = createFileLogger(options);
  const crashed = (error) => log.error(error, 'The process stopped on an unhandled error', { EventCategory: 'exception' });
  const undo = [captureRequests(log, options), captureConsole(log)];
  process.on('uncaughtExceptionMonitor', crashed); // does not change what happens next
  log.uninstall = async () => {
    undo.forEach((step) => step());
    process.off('uncaughtExceptionMonitor', crashed);
    delete globalThis[INSTALLED];
    await log.flush();
  };
  return (globalThis[INSTALLED] = log);
}

/** The logger made by installNode, from anywhere in the app. Undefined when it is not installed. */
function nodeLogger() {
  return globalThis[INSTALLED];
}

/**
 * Answers `POST /blackbox/v1/events` with a web Request and Response, for errors in the browser. Anyone can post here, so
 * the size is limited, the address comes from the request, and an event cannot claim to be a security event or a known user.
 */
async function browserEvents(request) {
  const log = nodeLogger();
  if (!log) return new Response(null, { status: 404 });
  const length = request.headers.get('content-length');
  if (length === null) return new Response(null, { status: 411 });
  if (!(Number(length) <= MAX_EVENT_BYTES)) return new Response(null, { status: 413 });

  let events;
  try {
    events = (await request.json())?.events;
  } catch {
    return new Response(null, { status: 400 });
  }
  if (!Array.isArray(events) || events.length > MAX_EVENTS) return new Response(null, { status: 400 });

  const ip = clientIp(Object.fromEntries(request.headers));
  const userAgent = request.headers.get('user-agent') || undefined;
  for (const item of events) {
    if (item && typeof item === 'object') log.file.write(fromBrowser(item, ip, userAgent));
  }
  return new Response(null, { status: 202 });
}

function fromBrowser(item, ip, userAgent) {
  const text = (name) => (typeof item[name] === 'string' ? item[name] : undefined);
  const number = (name) => (typeof item[name] === 'number' ? item[name] : undefined);
  const known = [
    '@t', '@l', '@mt', '@m', '@x', 'Exception', 'Application', 'TraceId', 'EventCategory', 'Url', 'Path', 'RequestPath',
    'Method', 'RequestMethod', 'StatusCode', 'DurationMs', 'RequestBody', 'ResponseBody',
  ];
  const sent = Date.parse(text('@t'));
  return {
    Timestamp: Math.abs(Date.now() - sent) < 86400000 ? new Date(sent) : new Date(),
    Severity: ['Verbose', 'Debug', 'Warning', 'Error', 'Fatal'].includes(item['@l']) ? item['@l'] : 'Information',
    Message: text('@m') || text('@mt'),
    EventCategory: ['exception', 'api_request'].includes(item.EventCategory) ? item.EventCategory : 'application',
    Application: text('Application'),
    TraceId: /^[0-9a-f]{32}$/i.test(text('TraceId')) ? item.TraceId.toLowerCase() : undefined,
    ClientIp: ip,
    UserAgent: userAgent,
    Method: text('Method') || text('RequestMethod'),
    Path: text('Path') || text('RequestPath'),
    StatusCode: number('StatusCode'),
    DurationMs: number('DurationMs'),
    Url: text('Url'),
    RequestBody: text('RequestBody'),
    ResponseBody: text('ResponseBody'),
    Exception: text('@x') || text('Exception'),
    Source: 'browser',
    // Kept apart from the fields the server knows to be true.
    Browser: Object.fromEntries(Object.entries(item).filter(([name]) => !known.includes(name))),
  };
}

module.exports = { installNode, nodeLogger, createFileLogger, browserEvents, clientIp };
