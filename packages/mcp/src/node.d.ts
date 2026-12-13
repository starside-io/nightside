// SPDX-License-Identifier: Apache-2.0 OR MIT
// The few Node built-in APIs this package uses, typed by hand: the
// workspace has no @types/node, and this package has no dependency but
// @starside-io/nightside.

interface ImportMeta {
  readonly url: string;
}

declare module "node:fs/promises" {
  interface Stats {
    readonly mode: number;
    readonly size: number;
    isFile(): boolean;
    isDirectory(): boolean;
    isSymbolicLink(): boolean;
  }
  interface FileHandle {
    read(
      buffer: Uint8Array,
      offset: number,
      length: number,
      position: number,
    ): Promise<{ bytesRead: number }>;
    write(buffer: Uint8Array): Promise<{ bytesWritten: number }>;
    stat(): Promise<Stats>;
    sync(): Promise<void>;
    close(): Promise<void>;
  }
  export function open(path: string, flags: number, mode?: number): Promise<FileHandle>;
  export function lstat(path: string): Promise<Stats>;
  export function readdir(path: string): Promise<string[]>;
  export function mkdir(
    path: string,
    options: { recursive?: boolean; mode?: number },
  ): Promise<unknown>;
  export function rename(from: string, to: string): Promise<void>;
  export function rm(path: string, options: { recursive: boolean; force: boolean }): Promise<void>;
  export function rmdir(path: string): Promise<void>;
  export function unlink(path: string): Promise<void>;
  export function chmod(path: string, mode: number): Promise<void>;
}

declare module "node:fs" {
  export const constants: {
    readonly O_RDONLY: number;
    readonly O_WRONLY: number;
    readonly O_CREAT: number;
    readonly O_EXCL: number;
    readonly O_NOFOLLOW: number;
  };
  export function readFileSync(path: string): Uint8Array;
  export function lstatSync(path: string): { isFile(): boolean };
}

declare module "node:path" {
  export function join(...parts: string[]): string;
  export function resolve(...parts: string[]): string;
  export function isAbsolute(path: string): boolean;
}

declare module "node:process" {
  interface ReadStream {
    on(event: "data", listener: (chunk: Uint8Array) => void): ReadStream;
    on(event: "end" | "close", listener: () => void): ReadStream;
    on(event: "error", listener: (error: Error) => void): ReadStream;
  }
  const process: {
    readonly argv: string[];
    readonly env: Record<string, string | undefined>;
    readonly platform: string;
    readonly stdin: ReadStream;
    readonly stdout: { write(text: string): boolean };
    readonly stderr: { write(text: string): boolean };
    exitCode: number | undefined;
    exit(code: number): never;
  };
  export default process;
}
