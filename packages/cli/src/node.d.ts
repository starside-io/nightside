// SPDX-License-Identifier: Apache-2.0 OR MIT
// The few Node built-in APIs the launcher uses, typed by hand: the workspace
// has no @types/node, and this package has no dependencies.

interface ImportMeta {
  readonly url: string;
}

declare module "node:child_process" {
  interface ChildProcess {
    kill(signal: string): boolean;
    on(event: "error", listener: (error: Error) => void): ChildProcess;
    on(event: "exit", listener: (code: number | null, signal: string | null) => void): ChildProcess;
  }
  export function spawn(
    command: string,
    args: readonly string[],
    options: { stdio: "inherit" },
  ): ChildProcess;
}

declare module "node:module" {
  export function createRequire(from: string): { resolve(specifier: string): string };
}

declare module "node:path" {
  export function dirname(path: string): string;
  export function join(...parts: string[]): string;
}

declare module "node:process" {
  const process: {
    readonly argv: string[];
    readonly platform: string;
    readonly arch: string;
    readonly pid: number;
    readonly stderr: { write(text: string): void };
    on(event: string, listener: (signal: string) => void): void;
    off(event: string, listener: (signal: string) => void): void;
    kill(pid: number, signal: string): void;
    exit(code: number): never;
  };
  export default process;
}
