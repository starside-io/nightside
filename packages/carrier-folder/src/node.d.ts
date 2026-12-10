// SPDX-License-Identifier: Apache-2.0 OR MIT
// The few Node built-in APIs folder.ts uses, typed by hand: the workspace
// has no @types/node, and this package has no dependency but
// @starside-io/nightside.

declare module "node:fs/promises" {
  interface FileHandle {
    writeFile(data: Uint8Array): Promise<void>;
    sync(): Promise<void>;
    close(): Promise<void>;
  }
  interface Dirent {
    readonly name: string;
    isFile(): boolean;
    isDirectory(): boolean;
  }
  interface Stats {
    readonly size: number;
    readonly mtimeMs: number;
    isFile(): boolean;
  }
  export function open(path: string, flags: string, mode?: number): Promise<FileHandle>;
  export function readFile(path: string): Promise<Uint8Array>;
  export function readdir(path: string, options: { withFileTypes: true }): Promise<Dirent[]>;
  export function lstat(path: string): Promise<Stats>;
  export function link(existing: string, created: string): Promise<void>;
  export function unlink(path: string): Promise<void>;
  export function rename(from: string, to: string): Promise<void>;
  export function utimes(path: string, atime: number, mtime: number): Promise<void>;
}

declare module "node:path" {
  export function join(...parts: string[]): string;
}

/** Node's `import.meta.resolve` (Node 20.6 and later). */
interface ImportMeta {
  resolve(specifier: string): string;
}
