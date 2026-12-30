'use strict';

const MAX_LENGTH = 16000;
const MAX_DEPTH = 4;

function text(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function toJson(value) {
  const ancestors = [];
  try {
    return (
      JSON.stringify(value, function (key, item) {
        if (typeof item === 'bigint') return String(item);
        if (item instanceof Error) return describe(item, MAX_DEPTH);
        if (item === null || typeof item !== 'object') return item;
        while (ancestors.length && ancestors[ancestors.length - 1] !== this) ancestors.pop();
        if (ancestors.includes(item)) return '[Circular]';
        ancestors.push(item);
        return item;
      }) || ''
    );
  } catch (err) {
    return '';
  }
}

function isEvent(value) {
  return typeof Event !== 'undefined' && value instanceof Event;
}

function describeBody(body, depth) {
  if (typeof body === 'string') return body;
  if (typeof Blob !== 'undefined' && body instanceof Blob) {
    return 'Blob ' + (body.type || 'unknown type') + ', ' + body.size + ' bytes';
  }
  if (body instanceof Error || isEvent(body)) return describe(body, depth);
  return toJson(body);
}

function describe(error, depth) {
  if (error === null || typeof error !== 'object') return String(error);

  if (isEvent(error)) {
    const message = text(error.message);
    return 'Event ' + error.type + (message ? ': ' + message : '');
  }

  const name = text(error.name) || 'Error';
  const message = text(error.message);
  let out = text(error.stack);
  if (!out && message) out = name + ': ' + message;
  // Firefox and Safari stacks hold only the frames, not the message.
  else if (out && message && !out.includes(message)) out = name + ': ' + message + '\n' + out;
  if (!out) {
    const json = toJson(error);
    return json && json !== '{}' ? name + ': ' + json : name + ': no details (empty object)';
  }

  if (depth < MAX_DEPTH) {
    // Angular HttpErrorResponse keeps the server's answer in `error`, axios in `response.data`.
    const body = error.error != null ? error.error : error.response && error.response.data;
    if (body != null && body !== '') {
      const described = describeBody(body, depth + 1);
      if (described) out += '\nResponse: ' + described;
    }
    if (error.cause != null) out += '\nCaused by: ' + describe(error.cause, depth + 1);
  }
  return out;
}

/** Readable text for anything that can be thrown or rejected, never "[object Object]". */
function describeError(error) {
  let out;
  try {
    out = describe(error, 0);
  } catch (err) {
    out = 'Error: details could not be read';
  }
  return out.length > MAX_LENGTH ? out.slice(0, MAX_LENGTH) + '… (cut)' : out;
}

module.exports = { describeError };
