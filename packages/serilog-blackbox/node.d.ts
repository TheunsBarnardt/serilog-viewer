import type { IncomingMessage } from 'node:http';
import type { Logger } from './index';

export interface FileOptions {
  application: string;
  /** A folder, or a file such as `C:\Logs\Shop\blackbox-.json`. Default `Blackbox__LogPath`, then `C:\Logs\{application}`. */
  logPath?: string;
  /** Base64 of 32 random bytes. Default `Blackbox__Encryption__Key`. */
  encryptionKey?: string;
  environment?: string;
  retentionDays?: number;
  maxFileBytes?: number;
}

export interface NodeOptions extends FileOptions {
  /** Requests to leave out unless they fail with a 5xx status. Static files are always left out. */
  ignore?(request: IncomingMessage): boolean;
  /** Longer request bodies are not recorded. Default 1 MB. */
  maxBodyBytes?: number;
}

export interface FileLogger extends Logger {
  /** Resolves when everything logged so far is on disk. */
  flush(): Promise<void>;
}

export function installNode(options: NodeOptions): FileLogger & { uninstall(): Promise<void> };
export function nodeLogger(): FileLogger | undefined;
export function createFileLogger(options: FileOptions): FileLogger;
export function browserEvents(request: Request): Promise<Response>;
export function clientIp(headers: Record<string, string | string[] | undefined>, connection?: string): string | undefined;
