export type Properties = Record<string, unknown>;

export interface Logger {
  debug(message: string, properties?: Properties): void;
  information(message: string, properties?: Properties): void;
  warning(message: string, properties?: Properties): void;
  error(error: unknown, message: string, properties?: Properties): void;
}

export interface LoggerOptions {
  application: string;
  /** Where the server accepts events, without `/v1/events`. Default `/blackbox`. Empty turns logging off. */
  url?: string;
}

export function createLogger(options: LoggerOptions): Logger;
export function currentTraceId(): string;
export function startTrace(traceparent?: string | null): string;
export function newTraceId(): string;
export function parseTraceparent(traceparent?: string | null): string | undefined;
export function isBlackboxUrl(url: string): boolean;
export function describeError(error: unknown): string;
