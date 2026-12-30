'use strict';

const { createCipheriv, randomBytes, randomUUID } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// The same files as Serilog.Sinks.Blackbox. The format is described in BLACKBOX-ENCRYPTION.md.
const READABLE = [
  'TraceId', 'RequestId', 'UserId', 'TenantId', 'ClientIp', 'ForwardedFor', 'UserAgent', 'Host', 'Method',
  'Path', 'StatusCode', 'DurationMs', 'Operation', 'Success',
];
const PAYLOAD = ['Query', 'Url', 'RequestBody', 'ResponseBody', 'RequestHeaders', 'ResponseHeaders', 'Exception'];
const COLLECTIONS = {
  exception: 'api_exceptions',
  database: 'database_operations',
  security: 'security_events',
  performance: 'performance_metrics',
};
const MAX_WAITING = 10000;

// Not through console: that can be captured into this same file.
function report(message) {
  process.stderr.write('Blackbox: ' + message + '\n');
}

function parseKey(text) {
  const key = Buffer.from(String(text || '').trim(), 'base64');
  return key.length === 32 ? key : null;
}

function encrypt(key, eventId, payload, nonce = randomBytes(12)) {
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(Buffer.from(eventId, 'utf8'));
  const data = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final(), cipher.getAuthTag()]);
  return { v: 1, alg: 'A256GCM', nonce: nonce.toString('base64'), data: data.toString('base64') };
}

/** One event as it is stored: fields to search on stay readable, everything that can hold client data goes into Enc. */
function toDocument(event, options, key) {
  const { Timestamp, Severity, Message, EventCategory, Application, ...properties } = event;
  const category = EventCategory || (event.Exception ? 'exception' : 'application');
  const document = {
    EventId: randomUUID().replaceAll('-', ''),
    TimestampUtc: (Timestamp || new Date()).toISOString(),
    Severity: Severity || 'Information',
    Application: Application || options.application,
    Environment: options.environment,
    Server: os.hostname(),
    EventCategory: category,
    Collection: COLLECTIONS[category] || 'api_requests',
  };
  const payload = { Message };
  for (const [names, target] of [[READABLE, document], [PAYLOAD, payload]]) {
    for (const name of names) {
      if (properties[name] != null) target[name] = properties[name];
      delete properties[name];
    }
  }
  if (Object.keys(properties).length) payload.Properties = properties;
  if (key) document.Enc = encrypt(key, document.EventId, JSON.stringify(payload));
  else document.PayloadOmitted = true;
  return document;
}

/** Daily files, a new one at the size limit, old ones deleted. Events are queued, so a slow disk never slows a request. */
class BlackboxFile {
  constructor(options) {
    const env = process.env;
    this.options = {
      application: options.application,
      environment: options.environment || env.Blackbox__Environment || env.NODE_ENV || 'production',
      logPath: options.logPath || env.Blackbox__LogPath
        || path.join(process.platform === 'win32' ? 'C:\\Logs' : '/var/log', options.application.replace(/[<>:"/\\|?*]/g, '_')),
      retentionDays: Number(options.retentionDays || env.Blackbox__RetentionDays) || 180,
      maxFileBytes: Number(options.maxFileBytes || env.Blackbox__MaxFileBytes) || 100 * 1024 * 1024,
    };
    // Like the .NET library, accept a folder or a file such as C:\Logs\Shop\blackbox-.json.
    const file = /\.json$/i.test(this.options.logPath) ? this.options.logPath : path.join(this.options.logPath, 'blackbox-.json');
    this.folder = path.dirname(file);
    this.prefix = path.basename(file).slice(0, -'.json'.length);
    this.key = parseKey(options.encryptionKey || env.Blackbox__Encryption__Key);
    if (!this.key) report('Blackbox__Encryption__Key is missing or is not Base64 of 32 bytes. Messages, bodies and errors are left out of the log file.');

    this.waiting = [];
    this.dropped = 0;
    this.nextReport = 0;
    this.writing = null;
    process.once('exit', () => this.flushSync());
  }

  write(event) {
    if (this.waiting.length >= MAX_WAITING) {
      this.dropped++;
      return;
    }
    this.waiting.push({ Timestamp: new Date(), ...event });
    this.writing ||= new Promise(setImmediate).then(() => this.drain()).finally(() => (this.writing = null));
  }

  /** Resolves when everything queued so far is on disk. */
  async flush() {
    while (this.writing) await this.writing;
  }

  async drain() {
    while (this.waiting.length) {
      const events = this.waiting.splice(0, 200);
      try {
        const text = this.lines(events);
        const file = this.currentFile();
        await fs.promises.appendFile(file, text);
        this.size += Buffer.byteLength(text);
      } catch (err) {
        this.failed(err, events.length);
      }
    }
  }

  flushSync() {
    if (!this.waiting.length) return;
    try {
      fs.appendFileSync(this.currentFile(), this.lines(this.waiting.splice(0)));
    } catch (err) {
      this.failed(err, 0);
    }
  }

  lines(events) {
    let text = '';
    for (const event of events) {
      try {
        text += JSON.stringify(toDocument(event, this.options, this.key)) + '\n';
      } catch (err) {
        this.failed(err, 1); // for example a value that cannot be JSON
      }
    }
    return text;
  }

  currentFile() {
    const now = new Date();
    const day = String(now.getFullYear()) + String(now.getMonth() + 1).padStart(2, '0') + String(now.getDate()).padStart(2, '0');
    if (day !== this.day) {
      fs.mkdirSync(this.folder, { recursive: true });
      this.day = day;
      this.sequence = Math.max(0, ...this.files().filter((f) => f.day === day).map((f) => f.sequence));
      this.size = this.sizeOnDisk();
      this.deleteOld(now);
    }
    while (this.size >= this.options.maxFileBytes) {
      this.sequence++;
      this.size = this.sizeOnDisk();
    }
    return this.fileName();
  }

  fileName() {
    const suffix = this.sequence ? '_' + String(this.sequence).padStart(3, '0') : '';
    return path.join(this.folder, this.prefix + this.day + suffix + '.json');
  }

  sizeOnDisk() {
    return fs.statSync(this.fileName(), { throwIfNoEntry: false })?.size ?? 0;
  }

  files() {
    return fs.readdirSync(this.folder).flatMap((name) => {
      const match = name.startsWith(this.prefix) && /^(\d{8})(?:_(\d{3,}))?\.json$/.exec(name.slice(this.prefix.length));
      return match ? [{ name, day: match[1], sequence: Number(match[2] || 0) }] : [];
    });
  }

  deleteOld(now) {
    const cutoff = now.getTime() - this.options.retentionDays * 86400000;
    for (const { name, day } of this.files()) {
      const date = new Date(Number(day.slice(0, 4)), Number(day.slice(4, 6)) - 1, Number(day.slice(6)));
      if (date.getTime() < cutoff) fs.rmSync(path.join(this.folder, name), { force: true });
    }
  }

  failed(err, count) {
    this.dropped += count;
    this.day = undefined; // look at the folder again next time
    // At most once a minute, so a full disk does not flood the output.
    if (Date.now() < this.nextReport) return;
    this.nextReport = Date.now() + 60000;
    report('cannot write to ' + this.folder + ': ' + err.message + ' (' + this.dropped + ' events lost)');
  }
}

module.exports = { BlackboxFile, encrypt };
