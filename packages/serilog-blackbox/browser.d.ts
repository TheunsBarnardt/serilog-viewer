import type { Logger, LoggerOptions } from './index';

export interface BrowserOptions extends LoggerOptions {
  /** Also log every fetch call. Default off. */
  captureFetch?: boolean;
}

export function installBrowser(options: BrowserOptions): Logger;
