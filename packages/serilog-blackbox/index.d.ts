export interface BlackboxOptions {
  application: string;
  collectorUrl?: string;
  writeToken?: string;
}

export interface Logger {
  debug(message: string, properties?: Record<string, unknown>): void;
  information(message: string, properties?: Record<string, unknown>): void;
  warning(message: string, properties?: Record<string, unknown>): void;
  error(error: unknown, message: string, properties?: Record<string, unknown>): void;
  forTrace(traceId: string): Logger;
}

export function createLogger(options: BlackboxOptions): Logger;
export function currentTraceId(): string;
export function startTrace(traceparent?: string): string;
export function isCollectorUrl(url: string, collectorUrl?: string): boolean;
export function describeError(error: unknown): string;
