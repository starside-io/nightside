// SPDX-License-Identifier: Apache-2.0 OR MIT
// The few Node built-in APIs this package uses, typed by hand: the
// workspace has no @types/node. None of them appears in a public type.

declare module "node:dns/promises" {
  export class Resolver {
    constructor(options?: { timeout?: number; tries?: number });
    setServers(servers: string[]): void;
    resolveTxt(name: string): Promise<string[][]>;
    cancel(): void;
  }
}

declare module "node:dgram" {
  interface RemoteInfo {
    address: string;
    port: number;
  }
  interface Socket {
    on(event: "message", listener: (msg: Uint8Array, rinfo: RemoteInfo) => void): this;
    on(event: "error", listener: (err: Error) => void): this;
    once(event: "listening", listener: () => void): this;
    once(event: "error", listener: (err: Error) => void): this;
    bind(port: number, address: string): void;
    send(
      msg: Uint8Array,
      port: number,
      address: string,
      callback?: (err: Error | null) => void,
    ): void;
    address(): { address: string; port: number };
    close(callback?: () => void): void;
  }
  export function createSocket(type: "udp4" | "udp6"): Socket;
}

declare module "node:net" {
  interface Socket {
    on(event: "data", listener: (chunk: Uint8Array) => void): this;
    on(event: "error" | "close" | "end", listener: (err?: Error) => void): this;
    on(event: "timeout", listener: () => void): this;
    setTimeout(ms: number): this;
    write(data: Uint8Array): boolean;
    end(): void;
    destroy(): void;
  }
  interface Server {
    on(event: "error", listener: (err: Error) => void): this;
    once(event: "error", listener: (err: Error) => void): this;
    listen(port: number, host: string, callback: () => void): this;
    close(callback?: () => void): this;
    address(): { address: string; port: number } | string | null;
  }
  export function createServer(listener: (socket: Socket) => void): Server;
  export function isIPv6(input: string): boolean;
}
