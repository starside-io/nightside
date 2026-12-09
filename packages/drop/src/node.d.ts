// SPDX-License-Identifier: Apache-2.0 OR MIT
// The few Node built-in APIs file-store.ts and serve.ts use, typed by hand:
// the workspace has no @types/node, and this package has no dependencies.

declare module "node:fs/promises" {
  interface FileHandle {
    write(buffer: Uint8Array): Promise<{ bytesWritten: number }>;
    read(
      buffer: Uint8Array,
      offset: number,
      length: number,
      position: number,
    ): Promise<{ bytesRead: number }>;
    sync(): Promise<void>;
    close(): Promise<void>;
  }
  export function open(path: string, flags: string, mode?: number): Promise<FileHandle>;
  export function readFile(path: string): Promise<Uint8Array>;
  export function readdir(path: string): Promise<string[]>;
  export function link(existing: string, created: string): Promise<void>;
  export function unlink(path: string): Promise<void>;
  export function rename(from: string, to: string): Promise<void>;
  export function mkdir(
    path: string,
    options: { recursive: boolean; mode?: number },
  ): Promise<unknown>;
  export function stat(path: string): Promise<{ mtimeMs: number; size: number }>;
  export function rmdir(path: string): Promise<void>;
}

declare module "node:path" {
  export function join(...parts: string[]): string;
}

declare module "node:http" {
  interface IncomingMessage {
    readonly method?: string;
    readonly url?: string;
    readonly headersDistinct: Record<string, string[] | undefined>;
    readonly complete: boolean;
    iterator(options: { destroyOnReturn: boolean }): AsyncIterableIterator<Uint8Array>;
    destroy(): void;
  }
  interface ServerResponse {
    writeHead(status: number, headers: [string, string][]): ServerResponse;
    end(body?: Uint8Array, callback?: () => void): void;
    on(event: "finish", listener: () => void): void;
  }
  interface Server {
    listen(port: number, host: string, callback: () => void): Server;
    address(): { port: number; address: string } | string | null;
    close(callback?: () => void): void;
    on(event: "error", listener: (error: Error) => void): void;
  }
  export function createServer(
    listener: (request: IncomingMessage, response: ServerResponse) => void,
  ): Server;
}

declare module "node:process" {
  const process: {
    readonly argv: string[];
    exitCode: number | undefined;
    readonly stdout: { write(text: string): void };
    readonly stderr: { write(text: string): void };
    on(event: "SIGINT" | "SIGTERM", listener: () => void): void;
  };
  export default process;
}

declare module "node:timers" {
  export function setInterval(
    callback: () => void,
    ms: number,
  ): { unref(): void; [Symbol.dispose]?: () => void };
  export function clearInterval(timer: unknown): void;
}
